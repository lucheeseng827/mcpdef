// SPDX-License-Identifier: Apache-2.0
//! `mux` — many concurrent calls over one upstream connection. See
//! [`UpstreamHandle`].

use crate::{answer_request, note_refused, Exchange, Listened, Transport, TransportError};
use futures_util::future::BoxFuture;
use futures_util::FutureExt;
use mcpdef_core::wire::{error_code, meta_key, WireModel};
use mcpdef_core::{method, Id, Message};
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinHandle};

/// How many calls may wait on one upstream at once, unless configured otherwise.
pub const DEFAULT_MAX_INFLIGHT: usize = 16;

/// The first private id. Past the ids the opening uses, `0` and one for each
/// page of `tools/list` it reads, so a stray reply to the opening is never
/// taken for a call's.
const FIRST_ID: i64 = 100;

/// How many notifications a subscriber may fall behind by before it misses some.
const NOTIFICATION_BUFFER: usize = 64;

/// The most calls given up on, and not answered since, that a pipe keeps
/// track of ([`Abandoned`]).
const ABANDONED_KEPT: usize = 1024;

/// What answers a request an upstream sends its client
/// ([`UpstreamHandle::ask_with`]): given the request, the answer to send
/// back, under the request's own id.
pub type Asks = Arc<dyn Fn(Message) -> BoxFuture<'static, Message> + Send + Sync>;

/// Where a handle's [`Asks`] is kept once it is set: the actor reads it as
/// each request comes.
type AsksSlot = Arc<OnceLock<Asks>>;

/// The time the upstream's requests have spent waiting for their answers,
/// which a call's timeout does not count (D4): a person may be answering one.
#[derive(Default)]
struct Waits {
    state: Mutex<WaitState>,
    /// Told each time the last request waiting has its answer.
    ended: Notify,
}

#[derive(Default)]
struct WaitState {
    /// How many requests wait now.
    now: usize,
    /// Since when some request has waited, if one does.
    since: Option<tokio::time::Instant>,
    /// How long some request waited, up to `since`.
    before: Duration,
}

impl Waits {
    /// How long some request has waited, up to now.
    fn accrued(&self) -> Duration {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.before + state.since.map_or(Duration::ZERO, |since| since.elapsed())
    }

    fn waiting(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now
            > 0
    }

    /// One more request waits, until what this returns is dropped.
    fn begin(self: &Arc<Self>) -> WaitEnds {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.now == 0 {
            state.since = Some(tokio::time::Instant::now());
        }
        state.now += 1;
        WaitEnds(Arc::clone(self))
    }
}

/// One request waiting for its answer ([`Waits::begin`]).
struct WaitEnds(Arc<Waits>);

impl Drop for WaitEnds {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.now -= 1;
        if state.now == 0 {
            if let Some(since) = state.since.take() {
                state.before += since.elapsed();
            }
            drop(state);
            self.0.ended.notify_waiters();
        }
    }
}

/// `asks`, with each request it is asked counted among the upstream's
/// `waits` until it is answered or given up on: a call's timeout does not run
/// while one waits (D4).
fn counted(waits: &Arc<Waits>, asks: Asks) -> Asks {
    let waits = Arc::clone(waits);
    Arc::new(move |request| {
        let waiting = waits.begin();
        let answer = asks(request);
        Box::pin(async move {
            let _waiting = waiting;
            answer.await
        })
    })
}

/// `work`, given `limit` of the time no request of the upstream's waited for
/// its answer: `None` once that has run out. The time one waits does not
/// count against it, nor does any of it until the last one has its answer.
async fn within<T>(
    limit: Duration,
    waits: &Waits,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::pin!(work);
    let start = tokio::time::Instant::now();
    let waited_before = waits.accrued();
    let deadline = || start + limit + (waits.accrued() - waited_before);
    loop {
        tokio::select! {
            done = &mut work => return Some(done),
            () = tokio::time::sleep_until(deadline()) => {
                // Watched before looking, so that the end of a wait in
                // between still wakes it.
                let ended = waits.ended.notified();
                tokio::pin!(ended);
                ended.as_mut().enable();
                if waits.waiting() {
                    tokio::select! {
                        done = &mut work => return Some(done),
                        () = ended => {}
                    }
                } else if deadline() <= tokio::time::Instant::now() {
                    return None;
                }
            }
        }
    }
}

/// How an [`UpstreamHandle`] treats its upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleOptions {
    /// The most calls that may wait on the upstream at once. At least 1.
    pub max_inflight: usize,
    /// Declare the upstream down once this many calls in a row have failed or
    /// timed out. `None` never does. For a peer with no connection to lose, such
    /// as a Streamable-HTTP endpoint, this is the only way it goes down.
    pub trip_after: Option<u32>,
}

impl Default for HandleOptions {
    fn default() -> Self {
        HandleOptions {
            max_inflight: DEFAULT_MAX_INFLIGHT,
            trip_after: None,
        }
    }
}

/// Why [`UpstreamHandle::call`] returned no reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// No reply within the call's timeout. The upstream may still answer; that
    /// reply is dropped.
    #[error("no reply within {}ms", .0.as_millis())]
    Timeout(Duration),
    /// The upstream's connection closed or failed, or too many calls in a row
    /// failed (see [`HandleOptions::trip_after`]). This call failed, and every
    /// later call on the handle fails at once.
    #[error("the upstream is down: {0}")]
    Down(Arc<str>),
    /// This call failed, but the upstream is still up: sending its request
    /// failed for that request alone, or the upstream answered it with nothing.
    /// The message is the transport's.
    #[error("{0}")]
    Failed(Arc<str>),
    /// The upstream refused the credentials the call's request carried
    /// ([`TransportError::Unauthorized`]), and fresh ones changed nothing. It
    /// counts as a failure, like [`Failed`](Self::Failed).
    #[error("{0}")]
    Unauthorized(Arc<str>),
    /// The call's request was not sent: there were no credentials to send
    /// with it ([`TransportError::Credentials`]), since a secret could not be
    /// read or a token endpoint gave no token. The message says why. It counts
    /// as a failure, like [`Failed`](Self::Failed).
    #[error("{0}")]
    NoCredentials(Arc<str>),
}

/// The error for a call whose request could not be sent or answered, while
/// the upstream stays up.
fn failed(error: TransportError) -> CallError {
    match error {
        TransportError::Unauthorized(_) => CallError::Unauthorized(error.to_string().into()),
        TransportError::Credentials(why) => CallError::NoCredentials(why.into()),
        error => CallError::Failed(error.to_string().into()),
    }
}

/// Where a call's own messages go while it runs: its progress, and the log
/// messages in its own answer stream. A receiver that falls behind misses
/// some, rather than hold the upstream up: they say how a call is going, and
/// its answer does not wait on them.
pub type Along = mpsc::Sender<Message>;

/// A call that asked for progress, by the private token its request went up
/// under.
struct Progress {
    /// The token the call's client gave, which its progress goes back under.
    token: Value,
    /// Where its progress goes. With nowhere, it is dropped.
    along: Option<Along>,
}

/// The calls waiting on an upstream that asked for progress.
type ProgressCalls = Arc<Mutex<HashMap<i64, Progress>>>;

/// Stops routing a call's progress once the call is over, answered or not.
struct Tracked {
    calls: ProgressCalls,
    id: i64,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// Hand on a notification from the upstream.
///
/// - Progress goes to the call it is for, under the token that call's client
///   gave, or nowhere if the call cannot hear it. Progress belongs to one
///   request: one that names no call waiting, a call that is over or none at
///   all, has no one to go to, and is dropped, with MCPdef's own token on it.
/// - A log message goes to `along` when it came in that call's own answer.
/// - Anything else, a change among them, goes to every subscriber.
fn hand_on(
    message: Message,
    calls: &ProgressCalls,
    notifications: &Notifications,
    along: Option<&Along>,
) {
    let name = message.method();
    if name == Some(method::PROGRESS) {
        let private = progress_token(&message);
        let calls = calls.lock().unwrap_or_else(PoisonError::into_inner);
        let call = private.and_then(|private| calls.get(&private));
        if let Some((along, token)) = call.and_then(|c| Some((c.along.as_ref()?, &c.token))) {
            let mut message = message;
            if let Some(params) = message.params.as_mut().and_then(Value::as_object_mut) {
                params.insert("progressToken".into(), token.clone());
            }
            let _ = along.try_send(message);
        }
        return;
    } else if name == Some(method::LOG_MESSAGE) {
        if let Some(along) = along {
            let _ = along.try_send(message);
            return;
        }
    }
    if let Some(subscribers) = notifications.get() {
        let _ = subscribers.send(message);
    }
}

/// The private token a `notifications/progress` names, if it names one.
fn progress_token(message: &Message) -> Option<i64> {
    message.params.as_ref()?.get("progressToken")?.as_i64()
}

/// Hand each notification `transport` already holds on, as [`hand_on`] does,
/// without waiting for more: a change to the subscribers, and progress
/// nowhere, since no call is waiting yet. Anything else it holds is dropped:
/// no caller is waiting for it.
fn publish_held(
    transport: &mut dyn Transport,
    calls: &ProgressCalls,
    notifications: &Notifications,
) {
    // Unconstrained: a task out of its scheduling budget would find even a
    // message already queued not ready.
    while let Some(Ok(Some(message))) = tokio::task::unconstrained(transport.recv()).now_or_never()
    {
        if message.is_notification() {
            hand_on(message, calls, notifications, None);
        }
    }
}

/// A cloneable handle to one upstream connection, shared by every call to it.
///
/// The handle fronts a task, the *actor*, that owns the upstream's
/// [`Transport`]. Callers hand it requests; it writes them to the transport one
/// at a time and routes each reply back to whoever sent the request.
///
/// A transport with a [concurrent side](Transport::concurrent), such as a
/// Streamable-HTTP endpoint, needs no actor: each call goes straight to it from
/// its caller's task, and many run at once. Private ids, the in-flight cap and
/// notifications work the same either way.
///
/// - **Private ids.** A request goes out under an id from the handle's own
///   counter, and its reply comes back under the caller's id. Two callers may use
///   the same id (two downstream clients both sending `id: 1` is the normal
///   case), and neither sees the other's reply.
/// - **Routing by id.** Replies are matched to requests through a map, so they
///   may arrive in any order. A reply that matches no waiting call, such as one
///   that arrives after its call timed out, is dropped. It is never handed to
///   another call.
/// - **Private progress tokens.** A request that asks for progress goes out
///   under a private token too, the number of its private id. The call's
///   progress comes back to its caller under the caller's own token, through
///   [`call_along`](Self::call_along). It goes nowhere for a caller that gave
///   no way to hear it, nor once the call is over.
/// - **Notifications** from the upstream reach every receiver made by
///   [`subscribe`](Self::subscribe), except a call's own: its progress, and
///   a log message in its own answer stream, go to that call. Requests from
///   the upstream (sampling, roots, elicitation) are not relayed yet, and are
///   answered as before.
/// - **An in-flight cap.** At most `max_inflight` calls wait on the upstream at
///   once. Further calls queue for a slot, and the queueing counts against their
///   timeout. A call gives its slot back when its caller stops waiting.
/// - **Down.** Once the connection closes or fails, every waiting call fails
///   with [`CallError::Down`], and so does every later one, at once. A send that
///   fails because the connection is gone counts; one that fails only its own
///   request, such as an HTTP error status or a sandbox trap, does not. A
///   Streamable-HTTP session the upstream no longer knows counts too.
///   [`watch`](Self::watch) waits for this.
/// - **A run of failures.** The handle counts the calls in a row that failed or
///   timed out ([`failures`](Self::failures)). With
///   [`HandleOptions::trip_after`] set, reaching it takes the upstream down.
///
/// The actor writes one request at a time and does not read while it writes.
/// On stdio that could deadlock only if both directions filled their pipes at
/// once: a request larger than the pipe buffer, sent while the upstream is
/// itself blocked writing a large reply instead of reading.
///
/// Dropping the last handle stops the actor and closes the transport.
#[derive(Clone)]
pub struct UpstreamHandle {
    shared: Arc<Shared>,
}

struct Shared {
    /// The upstream's id, for diagnostics.
    name: Arc<str>,
    route: Route,
    slots: Arc<Semaphore>,
    max_inflight: usize,
    next_id: AtomicI64,
    notifications: Notifications,
    /// The calls waiting that asked for progress.
    progress: ProgressCalls,
    /// Why the upstream is down, once it is.
    down: Arc<DownSignal>,
    /// Calls in a row that failed or timed out.
    failures: AtomicU64,
    trip_after: Option<u32>,
    /// Room for the cancellations on their way to a direct peer at once.
    cancels: Arc<Semaphore>,
    /// Room for the notifications on their way to the upstream at once
    /// ([`UpstreamHandle::notify`]).
    notices: Arc<Semaphore>,
    /// What keeps a stream of the upstream's own open, once
    /// [`UpstreamHandle::hear`] starts it: it stops with the last handle.
    hearing: Mutex<Option<AbortHandle>>,
    /// What holds each [`Listen`] open: each stops with the last handle too,
    /// so that none keeps the connection open.
    listens: Mutex<Vec<AbortHandle>>,
    /// What answers the upstream's requests, once
    /// [`UpstreamHandle::ask_with`] sets it.
    asks: AsksSlot,
    /// How long those have waited, which calls' timeouts do not count.
    waits: Arc<Waits>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        let hearing = self
            .hearing
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(hearing) = hearing.take() {
            hearing.abort();
        }
        let listens = self
            .listens
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for listen in listens.drain(..) {
            listen.abort();
        }
    }
}

/// How many cancellations may be on their way to one direct peer at once.
/// Past that, a call its caller stopped waiting on goes untold, as one whose
/// cancellation is lost does: the revisions make a cancellation a courtesy
/// that may cross the answer, or never arrive.
const CANCELS_AT_ONCE: usize = 16;

/// How long a cancellation may take on its way before it is given up.
const CANCEL_WITHIN: Duration = Duration::from_secs(10);

/// How many notifications may be on their way to one upstream at once. Past
/// that, one is not sent: an upstream that many behind is not keeping up, and
/// what [`UpstreamHandle::notify`] sends says only that something changed,
/// which the next one it is sent says again.
const NOTICES_AT_ONCE: usize = 16;

/// How long a notification to a direct peer may take on its way before it is
/// given up.
const NOTICE_WITHIN: Duration = Duration::from_secs(10);

/// Why an upstream is down, once it is, and a way to wait for that.
#[derive(Default)]
struct DownSignal {
    reason: OnceLock<Arc<str>>,
    changed: Notify,
}

impl DownSignal {
    /// Record why the upstream went down, unless a reason is already recorded,
    /// and return the one that stands.
    fn set(&self, reason: impl Into<Arc<str>>) -> Arc<str> {
        let mut first = false;
        let reason = Arc::clone(self.reason.get_or_init(|| {
            first = true;
            reason.into()
        }));
        if first {
            self.changed.notify_waiters();
        }
        reason
    }

    fn get(&self) -> Option<&Arc<str>> {
        self.reason.get()
    }

    async fn wait(&self) -> Arc<str> {
        loop {
            // Register before looking, so a reason set in between still wakes us.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(reason) = self.get() {
                return Arc::clone(reason);
            }
            changed.await;
        }
    }
}

/// Waits for an upstream to go down, without keeping its connection open the way
/// a handle does. Made by [`UpstreamHandle::watch`].
#[derive(Clone)]
pub struct DownWatch(Arc<DownSignal>);

impl DownWatch {
    /// Resolves once the upstream is down, with why. Never resolves if the last
    /// handle is dropped first: that closes the connection without it failing.
    pub async fn down(&self) -> Arc<str> {
        self.0.wait().await
    }

    /// Why the upstream is down, if it is.
    pub fn reason(&self) -> Option<Arc<str>> {
        self.0.get().cloned()
    }
}

/// Where a call goes.
#[derive(Clone)]
enum Route {
    /// To the actor that owns the transport.
    Actor(mpsc::UnboundedSender<Command>),
    /// Straight to a peer that takes concurrent requests.
    Direct(Arc<dyn Exchange>),
}

/// The notification channel, made on the first [`UpstreamHandle::subscribe`]:
/// an upstream nobody listens to keeps no buffer.
type Notifications = Arc<OnceLock<broadcast::Sender<Message>>>;

enum Command {
    /// Send `request` (already under its private `id`) and reply to `reply`.
    ///
    /// The request is boxed because the queue allocates its slots in blocks, and
    /// every idle upstream holds one.
    Call {
        id: i64,
        request: Box<Message>,
        reply: oneshot::Sender<Result<Message, CallError>>,
        slot: OwnedSemaphorePermit,
        /// What answers a request the upstream sends while this call is the
        /// only one in flight ([`UpstreamHandle::call_asking`]).
        asks: Option<Asks>,
    },
    /// The caller of `id` stopped waiting.
    Forget(i64),
    /// The caller of `id` stopped waiting because the upstream ended the
    /// call itself: it is let go of with no word back.
    Release(i64),
    /// Send `answer` to the upstream's request `id`, if it still waits for
    /// one ([`UpstreamHandle::ask_with`]).
    Answer { id: Id, answer: Message },
    /// Send `notice`, a notification, holding `place` among those on their
    /// way until it is sent ([`UpstreamHandle::notify`]).
    Notify {
        notice: Box<Message>,
        place: OwnedSemaphorePermit,
    },
}

impl UpstreamHandle {
    /// Take over an open `transport` and return the first handle to it: its
    /// concurrent side if it has one, or else a new actor that owns it.
    ///
    /// Open means the connect handshake has already run on it. `max_inflight` is
    /// at least 1. Must be called within a Tokio runtime.
    pub fn spawn(
        name: impl Into<String>,
        transport: Box<dyn Transport>,
        max_inflight: usize,
    ) -> UpstreamHandle {
        let options = HandleOptions {
            max_inflight,
            ..HandleOptions::default()
        };
        Self::spawn_with(name, transport, options)
    }

    /// [`spawn`](Self::spawn), with every option.
    pub fn spawn_with(
        name: impl Into<String>,
        transport: Box<dyn Transport>,
        options: HandleOptions,
    ) -> UpstreamHandle {
        Self::start(name, transport, options, Notifications::default())
    }

    /// [`spawn_with`](Self::spawn_with), subscribed from the start: the
    /// receiver gets every notification the upstream sends once it is handed
    /// over, including one already waiting on the transport. A
    /// [`subscribe`](Self::subscribe) after spawning misses whatever the actor
    /// reads first.
    pub fn spawn_listening(
        name: impl Into<String>,
        transport: Box<dyn Transport>,
        options: HandleOptions,
    ) -> (UpstreamHandle, broadcast::Receiver<Message>) {
        let (sender, receiver) = broadcast::channel(NOTIFICATION_BUFFER);
        let notifications = Notifications::new(OnceLock::from(sender));
        (
            Self::start(name, transport, options, notifications),
            receiver,
        )
    }

    /// Take `transport` over, handing the notifications it carries to
    /// `notifications`' subscribers.
    ///
    /// A transport with a concurrent side is called through that, and nothing
    /// reads the transport itself again. What it already holds, which can be
    /// the rest of the answer to the opening's last request, goes to
    /// subscribers now, as the notifications in a call's answer do.
    fn start(
        name: impl Into<String>,
        mut transport: Box<dyn Transport>,
        options: HandleOptions,
        notifications: Notifications,
    ) -> UpstreamHandle {
        let max_inflight = options.max_inflight.clamp(1, Semaphore::MAX_PERMITS);
        let down = Arc::new(DownSignal::default());
        let progress = ProgressCalls::default();
        let name: Arc<str> = name.into().into();
        let asks = AsksSlot::default();
        let route = match transport.concurrent() {
            Some(peer) => {
                publish_held(&mut *transport, &progress, &notifications);
                Route::Direct(peer)
            }
            None => {
                let (commands, queue) = mpsc::unbounded_channel();
                let actor = Actor {
                    name: Arc::clone(&name),
                    inline: transport.replies_inline(),
                    transport,
                    queue,
                    answers: commands.downgrade(),
                    waiting: HashMap::new(),
                    abandoned: Abandoned::default(),
                    asks: Arc::clone(&asks),
                    asking: HashMap::new(),
                    notifications: Arc::clone(&notifications),
                    progress: Arc::clone(&progress),
                    down: Arc::clone(&down),
                };
                tokio::spawn(actor.run());
                Route::Actor(commands)
            }
        };
        UpstreamHandle {
            shared: Arc::new(Shared {
                name,
                route,
                slots: Arc::new(Semaphore::new(max_inflight)),
                max_inflight,
                next_id: AtomicI64::new(FIRST_ID),
                notifications,
                progress,
                down,
                failures: AtomicU64::new(0),
                trip_after: options.trip_after,
                cancels: Arc::new(Semaphore::new(CANCELS_AT_ONCE)),
                notices: Arc::new(Semaphore::new(NOTICES_AT_ONCE)),
                hearing: Mutex::new(None),
                listens: Mutex::new(Vec::new()),
                asks,
                waits: Arc::default(),
            }),
        }
    }

    /// Send `request` and wait for its reply, for at most `timeout` if one is
    /// given.
    ///
    /// The request's id is swapped for a private one on the way out and put back
    /// on the reply, so any id will do. The timeout covers the whole call:
    /// waiting for a slot, sending, and waiting for the reply. A caller that
    /// stops waiting, whether by timing out or by dropping this future, gives
    /// its slot back, and a reply that arrives after that is dropped.
    pub async fn call(
        &self,
        request: Message,
        timeout: Option<Duration>,
    ) -> Result<Message, CallError> {
        self.call_forwarding(request, timeout, &HeaderMap::new())
            .await
    }

    /// [`call`](Self::call), with `params`: `Mcp-Param-{Name}` headers the
    /// client sent that no annotation of its tool names, for a 2026-07-28
    /// Streamable-HTTP upstream to be sent as they came
    /// ([`Exchange::exchange_forwarding`]). An upstream on any other transport
    /// has no headers to put them in.
    pub async fn call_forwarding(
        &self,
        request: Message,
        timeout: Option<Duration>,
        params: &HeaderMap,
    ) -> Result<Message, CallError> {
        self.call_along(request, timeout, params, None).await
    }

    /// [`call_forwarding`](Self::call_forwarding), handing the call's own
    /// messages to `along` while it runs: its progress, under the token its
    /// client gave, and the log messages in its own answer stream.
    ///
    /// A request that asks for progress goes up under a private token from
    /// the same counter as its private id, so that two clients' tokens never
    /// meet upstream. With no `along`, its progress is dropped.
    pub async fn call_along(
        &self,
        request: Message,
        timeout: Option<Duration>,
        params: &HeaderMap,
        along: Option<Along>,
    ) -> Result<Message, CallError> {
        self.call_asking(request, timeout, params, along, None)
            .await
    }

    /// [`call_along`](Self::call_along), answering what the upstream asks
    /// its client for this call with `asks`, rather than with the
    /// connection's ([`ask_with`](Self::ask_with)).
    ///
    /// Which call a request is for is clear on Streamable HTTP, where it comes
    /// on the call's own answer stream: one on the standalone `GET` stream is
    /// no call's. A pipe does not say, so a request is this call's while it is
    /// the one call in flight on the connection, even one the upstream sends
    /// of its own accord meanwhile. With others in flight, or while a call
    /// given up on (its caller timed out or went) has not been answered, and
    /// so may still be running upstream, it goes to the connection's.
    ///
    /// Its wait is counted as the connection's is (D4): while a request it is
    /// answering waits, no call's timeout on the connection runs, this one's
    /// or another's, since a pipe's upstream may wait for that answer before
    /// it answers anything else. So `asks` must end in a bounded time, and at
    /// once when its call is given up on: the gateway's give up on the
    /// client within `[gateway] input_timeout_ms`.
    pub async fn call_asking(
        &self,
        mut request: Message,
        timeout: Option<Duration>,
        params: &HeaderMap,
        along: Option<Along>,
        asks: Option<Asks>,
    ) -> Result<Message, CallError> {
        let Some(caller_id) = request.id.take() else {
            return Err(CallError::Failed(
                "only a request, which has an id, gets a reply".into(),
            ));
        };
        let asks = asks.map(|asks| counted(&self.shared.waits, asks));
        let round_trip = self.round_trip(request, params, along, asks);
        // The time a request of the upstream's waits for its client is not
        // the call's: a person may be answering it (D4).
        let outcome = match timeout {
            Some(limit) => within(limit, &self.shared.waits, round_trip)
                .await
                .unwrap_or(Err(CallError::Timeout(limit))),
            None => round_trip.await,
        };
        self.tally(&outcome);
        let mut reply = outcome?;
        reply.id = Some(caller_id);
        Ok(reply)
    }

    /// Count a call's outcome toward the run of failures, and declare the
    /// upstream down once the run reaches [`HandleOptions::trip_after`].
    fn tally(&self, outcome: &Result<Message, CallError>) {
        let shared = &*self.shared;
        let failure = match outcome {
            // Any reply ends the run, an error reply included: the upstream
            // answered. Most calls find it at zero, so they only read it.
            Ok(_) => {
                if shared.failures.load(Ordering::Relaxed) != 0 {
                    shared.failures.store(0, Ordering::Relaxed);
                }
                return;
            }
            Err(CallError::Down(_)) => return,
            Err(failure) => failure,
        };
        let run = shared.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(limit) = shared.trip_after {
            if run >= u64::from(limit) {
                shared
                    .down
                    .set(format!("{run} calls in a row failed; the last: {failure}"));
            }
        }
    }

    async fn round_trip(
        &self,
        mut request: Message,
        params: &HeaderMap,
        along: Option<Along>,
        asks: Option<Asks>,
    ) -> Result<Message, CallError> {
        let shared = &*self.shared;
        if let Some(reason) = shared.down.get() {
            return Err(CallError::Down(Arc::clone(reason)));
        }
        let slot = Arc::clone(&shared.slots)
            .acquire_owned()
            .await
            .map_err(|_| self.down_error())?;
        let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
        request.id = Some(Id::Num(id));
        // Until the call is over, answered or not.
        let _tracked = self.track_progress(id, &mut request, along.clone());
        let commands = match &shared.route {
            Route::Direct(peer) => {
                // A caller that stops waiting, on a timeout or because its
                // client went away, drops the exchange and so closes the
                // call's response stream: a 2026-07-28 upstream reads that as
                // the cancellation. A 2025-11-25 one reads it as nothing, so it
                // is told, as that revision has a sender that stops waiting do.
                let mut stopping = Stopping {
                    peer,
                    room: &shared.cancels,
                    id,
                    armed: WireModel::of(&request) != Some(WireModel::Modern),
                };
                let route = |message| {
                    hand_on(
                        message,
                        &shared.progress,
                        &shared.notifications,
                        along.as_ref(),
                    )
                };
                let answer = peer
                    .exchange_asking(&request, params, &route, asks.as_ref())
                    .await;
                stopping.armed = false;
                drop(slot);
                return match answer {
                    Ok(answer) => self.reply_among(id, answer, along.as_ref()),
                    // The peer is there, but this connection to it is not:
                    // every later call would fail the same way.
                    Err(e @ (TransportError::SessionExpired | TransportError::Closed)) => {
                        Err(CallError::Down(shared.down.set(e.to_string())))
                    }
                    Err(e) => Err(failed(e)),
                };
            }
            Route::Actor(commands) => commands,
        };
        let (reply, answer) = oneshot::channel();
        commands
            .send(Command::Call {
                id,
                request: Box::new(request),
                reply,
                slot,
                asks,
            })
            .map_err(|_| self.down_error())?;
        // From here the actor may be holding the call, so a caller that stops
        // waiting must say so. Otherwise its slot waits for a reply that may
        // never come.
        let mut waiting = Waiting {
            commands,
            id,
            armed: true,
        };
        let answer = answer.await;
        waiting.armed = false;
        answer.unwrap_or_else(|_| Err(self.down_error()))
    }

    /// The reply to call `id` among what a direct exchange brought back.
    /// Notifications go to subscribers on the way.
    ///
    /// An exchange carries only this request, so the reply is the response under
    /// its id or under none: a peer that could not read the id answers with a
    /// null one (a JSON-RPC parse or invalid-request error).
    fn reply_among(
        &self,
        id: i64,
        answer: Vec<Message>,
        along: Option<&Along>,
    ) -> Result<Message, CallError> {
        let mut reply = None;
        for message in answer {
            if message.is_response() {
                let ours = match &message.id {
                    Some(Id::Num(n)) => *n == id,
                    None => true,
                    Some(Id::Str(_)) => false,
                };
                if ours && reply.is_none() {
                    reply = Some(message);
                }
            } else if message.is_notification() {
                let shared = &*self.shared;
                hand_on(message, &shared.progress, &shared.notifications, along);
            } else if message.is_request() {
                // The exchange answered it while the peer waited.
                note_refused(&self.shared.name, &message);
            }
        }
        reply.ok_or_else(|| CallError::Failed("the upstream's answer held no reply".into()))
    }

    /// If `request` asks for progress, send it up under `id` instead of the
    /// token its client gave, and keep that token, and where its progress
    /// goes, until the returned guard drops with the call. A token is a
    /// string or an integer: anything else asks for nothing, and goes up as it
    /// came.
    fn track_progress(
        &self,
        id: i64,
        request: &mut Message,
        along: Option<Along>,
    ) -> Option<Tracked> {
        let token = request
            .params
            .as_mut()?
            .get_mut("_meta")?
            .get_mut("progressToken")
            .filter(|token| token.is_string() || token.is_i64() || token.is_u64())?;
        let theirs = std::mem::replace(token, Value::from(id));
        let calls = &self.shared.progress;
        calls.lock().unwrap_or_else(PoisonError::into_inner).insert(
            id,
            Progress {
                token: theirs,
                along,
            },
        );
        Some(Tracked {
            calls: Arc::clone(calls),
            id,
        })
    }

    /// Keep the stream `hearing` asks the upstream for open as long as this
    /// connection lasts, and hand subscribers what comes on it, as word in an
    /// answer is. Each time one opens, `hearing.catch_up` goes to them too:
    /// what the upstream said while none was open went unheard.
    ///
    /// One that ends is opened again: at once if it lasted, and otherwise,
    /// like one that fails, after a wait that starts at a second and doubles
    /// to a minute. Each such wait is said on stderr. One the upstream does
    /// not offer is not asked for again. The stream holds no slot of the
    /// calls', and has no timeout: it ends with the last handle, or as the
    /// connection goes down.
    ///
    /// A `GET` stream is a direct (Streamable-HTTP) peer's alone: on any
    /// other transport the upstream says everything where it answers, and is
    /// heard there already. Once per handle: a second call does nothing.
    pub fn hear(&self, hearing: Hearing) {
        let shared = &*self.shared;
        if matches!(
            (&hearing.asking, &shared.route),
            (Asking::Get, Route::Actor(_))
        ) {
            return;
        }
        // Claimed before the keeper starts, so that a second call, from a
        // clone at the same moment, starts nothing the upstream sees.
        let mut slot = shared
            .hearing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slot.is_some() {
            return;
        }
        let keeper = Keeper {
            name: Arc::clone(&shared.name),
            route: shared.route.clone(),
            progress: Arc::clone(&shared.progress),
            notifications: Arc::clone(&shared.notifications),
            down: Arc::clone(&shared.down),
            id: shared.next_id.fetch_add(1, Ordering::Relaxed),
            slot: Arc::new(Semaphore::new(1)),
        };
        *slot = Some(tokio::spawn(keeper.keep(hearing)).abort_handle());
    }

    /// Answer each request the upstream sends its client with `asks` from
    /// now on: an `elicitation/create`, a `sampling/createMessage` or a
    /// `roots/list`, say. Until then, and without it, each is refused
    /// `-32601`, as [`answer_request`] says. A `ping` the handle answers
    /// itself all the same. Set once: a second call does nothing.
    ///
    /// Each is asked off the connection's own work, and the answer sent once
    /// it comes. While one waits, the calls on this upstream do not count the
    /// wait against their timeouts: a person may be answering it (D4). One
    /// the upstream cancels is dropped, and nothing is sent back. Over
    /// Streamable HTTP too: a request is answered off the stream it came on,
    /// a call's or the standalone `GET`, which goes on being read, so that
    /// the upstream's `notifications/cancelled` is heard while it waits.
    pub fn ask_with(&self, asks: Asks) {
        let counted = counted(&self.shared.waits, asks);
        if self.shared.asks.set(Arc::clone(&counted)).is_err() {
            return;
        }
        if let Route::Direct(peer) = &self.shared.route {
            peer.ask_with(counted);
        }
    }

    /// Send the upstream `notice`, a notification that something changed,
    /// such as `notifications/roots/list_changed`, without waiting for it to
    /// go. Over a pipe it goes in turn with the calls; to a direct peer, as a
    /// request of its own, given up after [`NOTICE_WITHIN`]. With
    /// [`NOTICES_AT_ONCE`] already on their way, it is not sent.
    pub fn notify(&self, notice: Message) {
        let shared = &*self.shared;
        let Ok(place) = Arc::clone(&shared.notices).try_acquire_owned() else {
            return;
        };
        match &shared.route {
            Route::Direct(peer) => {
                let peer = Arc::clone(peer);
                tokio::spawn(async move {
                    let _place = place;
                    let _ = tokio::time::timeout(NOTICE_WITHIN, peer.exchange(&notice)).await;
                });
            }
            Route::Actor(commands) => {
                let _ = commands.send(Command::Notify {
                    notice: Box::new(notice),
                    place,
                });
            }
        }
    }

    /// Hold `request`, a `subscriptions/listen` stamped for the upstream's
    /// revision, open until the [`Listen`] is dropped, the upstream ends it,
    /// or the connection goes down.
    ///
    /// It goes up under an id of its own, whatever `request` carries, so that
    /// two can be open at once, each acknowledged under its own. What the
    /// upstream says on it is handed to subscribers, as word in an answer is.
    /// It holds none of the calls' slots, and has no timeout.
    pub fn listen(&self, mut request: Message) -> Listen {
        let shared = &*self.shared;
        // What it hears its acknowledgement on, made if no subscriber has
        // made it yet.
        shared
            .notifications
            .get_or_init(|| broadcast::channel(NOTIFICATION_BUFFER).0);
        let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
        request.id = Some(Id::Num(id));
        let down = Arc::clone(&shared.down);
        let keeper = Keeper {
            name: Arc::clone(&shared.name),
            route: shared.route.clone(),
            progress: Arc::clone(&shared.progress),
            notifications: Arc::clone(&shared.notifications),
            down: Arc::clone(&shared.down),
            id,
            slot: Arc::new(Semaphore::new(1)),
        };
        let (acked, acknowledged) = oneshot::channel();
        let task = tokio::spawn(async move {
            tokio::select! {
                end = keeper.hold(request, acked) => end,
                _ = down.wait() => ListenEnd::Down,
            }
        });
        let abort = task.abort_handle();
        {
            let mut listens = shared
                .listens
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            listens.retain(|listen| !listen.is_finished());
            listens.push(abort.clone());
        }
        Listen {
            id,
            acknowledged: Some(acknowledged),
            end: Some(task),
            ended: None,
            abort,
        }
    }

    /// Receive the upstream's notifications from now on.
    ///
    /// A subscriber that falls more than 64 behind misses the oldest, and its
    /// next `recv` says how many.
    pub fn subscribe(&self) -> broadcast::Receiver<Message> {
        self.shared
            .notifications
            .get_or_init(|| broadcast::channel(NOTIFICATION_BUFFER).0)
            .subscribe()
    }

    /// End the session the upstream gave this connection, as a client that
    /// no longer needs it does: over Streamable HTTP, a `DELETE` under it
    /// ([`Exchange::end_session`]). The status the upstream answered with, or
    /// `None`, with nothing sent, when it gave none, as over a pipe. Calls
    /// still in flight are not waited for.
    pub async fn end_session(&self) -> Result<Option<u16>, TransportError> {
        match &self.shared.route {
            Route::Direct(peer) => peer.end_session().await,
            Route::Actor(_) => Ok(None),
        }
    }

    /// Why the upstream is down, once it is.
    pub fn down_reason(&self) -> Option<Arc<str>> {
        self.shared.down.get().cloned()
    }

    /// A way to wait for this upstream to go down that does not keep its
    /// connection open.
    pub fn watch(&self) -> DownWatch {
        DownWatch(Arc::clone(&self.shared.down))
    }

    /// How many calls in a row have failed or timed out since the last one
    /// that got a reply.
    pub fn failures(&self) -> u64 {
        self.shared.failures.load(Ordering::Relaxed)
    }

    /// The most calls that may wait on this upstream at once.
    pub fn max_inflight(&self) -> usize {
        self.shared.max_inflight
    }

    /// How many calls hold a slot now: sent or about to be, and still awaited.
    pub fn inflight(&self) -> usize {
        self.shared.max_inflight - self.shared.slots.available_permits()
    }

    fn down_error(&self) -> CallError {
        CallError::Down(
            self.shared
                .down
                .get()
                .cloned()
                .unwrap_or_else(|| "its connection task stopped".into()),
        )
    }
}

/// The notification that cancels call `id` upstream: what a sender that stops
/// waiting on a request sends, under the id the request went up with.
fn cancelled(id: i64) -> Message {
    Message::notification(
        method::CANCELLED,
        Some(json!({ "requestId": id, "reason": "MCPdef's caller stopped waiting" })),
    )
}

/// How [`UpstreamHandle::hear`] asks an upstream for the stream it sends word
/// on that it sends nowhere else.
#[derive(Debug, Clone)]
pub enum Asking {
    /// A 2025-11-25 server's: the standalone `GET` of its Streamable-HTTP
    /// endpoint.
    Get,
    /// A 2026-07-28 server's: this `subscriptions/listen` request, stamped
    /// for its revision, whose answer is the stream, on any transport. Its id
    /// is the handle's to give.
    Listen(Message),
}

/// What [`UpstreamHandle::hear`] keeps open, and what it says once it is.
#[derive(Debug, Clone)]
pub struct Hearing {
    /// How the stream is asked for.
    pub asking: Asking,
    /// Handed to subscribers each time a stream opens, as the upstream's own
    /// word would be: what it said while none was open went unheard, and so
    /// did what it said before the first one opened.
    pub catch_up: Vec<Message>,
}

/// A `subscriptions/listen` held open on an upstream
/// ([`UpstreamHandle::listen`]). Dropped, it is let go of: over HTTP its
/// stream closes, and over stdio the upstream is sent
/// `notifications/cancelled` naming it.
pub struct Listen {
    id: i64,
    acknowledged: Option<oneshot::Receiver<Acknowledged>>,
    end: Option<JoinHandle<ListenEnd>>,
    ended: Option<ListenEnd>,
    abort: AbortHandle,
}

/// What a [`Listen`] opened with.
#[derive(Debug, Clone)]
pub enum Acknowledged {
    /// The upstream's `notifications/subscriptions/acknowledged`.
    Said(Message),
    /// It came, but was not read: a subscriber that fell behind dropped it.
    Unread,
}

/// How a [`Listen`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenEnd {
    /// Its answer came, or over stdio the upstream cancelled it: the
    /// upstream ended it.
    Completed,
    /// The upstream does not serve `subscriptions/listen` (`-32601`): what it
    /// said.
    NotServed(String),
    /// It was refused, could not be sent, or broke: why.
    Failed(String),
    /// The connection is down.
    Down,
}

impl Listen {
    /// The id it went up under, which names its subscription.
    pub fn id(&self) -> i64 {
        self.id
    }

    /// Its acknowledgement, once the upstream sends it: `None` if it ended
    /// first, and once its acknowledgement has been taken.
    pub async fn acknowledged(&mut self) -> Option<Acknowledged> {
        let receiver = self.acknowledged.as_mut()?;
        let acked = receiver.await.ok();
        self.acknowledged = None;
        acked
    }

    /// How it ended, once it does.
    pub async fn ended(&mut self) -> ListenEnd {
        if let Some(end) = &self.ended {
            return end.clone();
        }
        let end = match self.end.as_mut() {
            // Cancelled only as the connection's last handle went.
            Some(task) => match task.await {
                Ok(end) => end,
                Err(e) if e.is_cancelled() => ListenEnd::Down,
                Err(e) => ListenEnd::Failed(format!("its task stopped ({e})")),
            },
            None => ListenEnd::Down,
        };
        self.end = None;
        self.ended = Some(end.clone());
        end
    }
}

impl Drop for Listen {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

/// How long [`UpstreamHandle::hear`] waits to open a stream again after one
/// failed or ended at once, doubling each time to [`HEAR_WAIT_MOST`].
const HEAR_WAIT_FIRST: Duration = Duration::from_secs(1);
const HEAR_WAIT_MOST: Duration = Duration::from_secs(60);

/// A stream that lasted this long ended as streams do, and is opened again at
/// once.
const HEAR_LASTED: Duration = Duration::from_secs(5);

/// What a stream kept open to an upstream needs of its handle, without the
/// handle itself: the last one dropped stops it (`Shared`'s drop).
struct Keeper {
    name: Arc<str>,
    route: Route,
    progress: ProgressCalls,
    notifications: Notifications,
    down: Arc<DownSignal>,
    /// The private id each `subscriptions/listen` goes under: one at a time,
    /// each over before the next is sent.
    id: i64,
    /// The actor takes a call with a slot: this is the stream's own, so that
    /// it holds none of the calls'.
    slot: Arc<Semaphore>,
}

/// How one stream kept open to an upstream came to an end.
enum Kept {
    /// The upstream offers none, or said it serves none: it is not asked for
    /// again. Why, if it is worth saying.
    NotOffered(Option<String>),
    /// It ended: it is opened again.
    Ended,
    /// It could not be opened, or broke: it is opened again after a wait.
    Failed(String),
    /// The connection is down: the one that replaces it keeps its own.
    Down,
}

impl Keeper {
    async fn keep(self, hearing: Hearing) {
        let mut wait = HEAR_WAIT_FIRST;
        loop {
            let (kept, opened) = tokio::select! {
                kept = self.once(&hearing) => kept,
                _ = self.down.wait() => return,
            };
            let lasted = opened.is_some_and(|opened| opened.elapsed() >= HEAR_LASTED);
            let why = match kept {
                Kept::NotOffered(why) => {
                    if let Some(why) = why {
                        eprintln!(
                            "mcpdef: upstream '{}' says its lists change, but {why}: what it says \
                             of them is heard only in its answers",
                            self.name
                        );
                    }
                    return;
                }
                Kept::Down => return,
                Kept::Ended if lasted => {
                    wait = HEAR_WAIT_FIRST;
                    continue;
                }
                Kept::Ended => "ended at once".to_string(),
                Kept::Failed(why) => why,
            };
            eprintln!(
                "mcpdef: upstream '{}': its own stream {why}; opening it again in {}s",
                self.name,
                wait.as_secs()
            );
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _ = self.down.wait() => return,
            }
            wait = (wait * 2).min(HEAR_WAIT_MOST);
        }
    }

    /// Open the stream `hearing` asks for, and keep it until it ends: how it
    /// ended, and when it opened, if it did.
    async fn once(&self, hearing: &Hearing) -> (Kept, Option<Instant>) {
        let opened = OnceLock::new();
        let along = |message: Message| {
            hand_on(message, &self.progress, &self.notifications, None);
        };
        // Once a stream is open: then, and only once.
        let caught_up = || {
            if opened.set(Instant::now()).is_ok() {
                for word in &hearing.catch_up {
                    hand_on(word.clone(), &self.progress, &self.notifications, None);
                }
            }
        };
        let kept = match &hearing.asking {
            Asking::Get => {
                let Route::Direct(peer) = &self.route else {
                    return (Kept::NotOffered(None), None);
                };
                match peer.listen(&along, &caught_up).await {
                    Ok(Listened::NotOffered) => Kept::NotOffered(None),
                    Ok(Listened::Ended) => Kept::Ended,
                    Err(e) => self.failed(e),
                }
            }
            Asking::Listen(request) => {
                let mut request = request.clone();
                request.id = Some(Id::Num(self.id));
                // What the upstream says of the stream, on either route: its
                // acknowledgement, that it is open, and over stdio its
                // `notifications/cancelled`, that it is over. Watched from
                // before it is sent, so that neither is missed.
                let mut heard = self.notifications.get().map(broadcast::Sender::subscribe);
                let answer = self.ask(request, &along);
                tokio::pin!(answer);
                let answer = loop {
                    tokio::select! {
                        answer = &mut answer => break answer,
                        said = said(&mut heard, self.id) => match said {
                            Said::Acknowledged(_) => caught_up(),
                            Said::Cancelled => {
                                // Let go of with no word back: the upstream
                                // has said it is over. Told before the call
                                // is dropped, so that its drop tells it
                                // nothing either.
                                if let Route::Actor(commands) = &self.route {
                                    let _ = commands.send(Command::Release(self.id));
                                }
                                break Ok(None);
                            }
                        },
                    }
                };
                // An acknowledgement read in the same turn as the answer. One
                // that fell behind may have missed it, as in `said`: the
                // acknowledgement came first, so it is what was dropped.
                if let Some(receiver) = heard.as_mut() {
                    loop {
                        match receiver.try_recv() {
                            Ok(notice) => {
                                if acknowledges(&notice, self.id) {
                                    caught_up();
                                }
                            }
                            Err(broadcast::error::TryRecvError::Lagged(_)) => caught_up(),
                            Err(_) => break,
                        }
                    }
                }
                match answer {
                    Ok(Some(reply)) => match &reply.error {
                        None => Kept::Ended,
                        Some(error) => match refused(error) {
                            Refused::NotServed(message) => Kept::NotOffered(Some(format!(
                                "it does not serve subscriptions/listen ({message})"
                            ))),
                            Refused::Other(why) => Kept::Failed(why),
                        },
                    },
                    // Its stream closed with no answer, or the upstream ended
                    // it.
                    Ok(None) => Kept::Ended,
                    Err(kept) => kept,
                }
            }
        };
        (kept, opened.get().copied())
    }

    /// Hold `request`, a `subscriptions/listen` under this keeper's id, open
    /// until it ends: how it ended. Its acknowledgement goes to `acked` as it
    /// comes.
    async fn hold(self, request: Message, acked: oneshot::Sender<Acknowledged>) -> ListenEnd {
        let mut acked = Some(acked);
        let mut ack = |word: Option<Message>| {
            if let Some(acked) = acked.take() {
                let _ = acked.send(word.map_or(Acknowledged::Unread, Acknowledged::Said));
            }
        };
        let along = |message: Message| {
            hand_on(message, &self.progress, &self.notifications, None);
        };
        // Watched from before it is sent, so that neither its acknowledgement
        // nor, over stdio, its cancellation is missed.
        let mut heard = self.notifications.get().map(broadcast::Sender::subscribe);
        let answer = self.ask(request, &along);
        tokio::pin!(answer);
        let answer = loop {
            tokio::select! {
                answer = &mut answer => break answer,
                said = said(&mut heard, self.id) => match said {
                    Said::Acknowledged(word) => ack(word),
                    Said::Cancelled => {
                        if let Route::Actor(commands) = &self.route {
                            let _ = commands.send(Command::Release(self.id));
                        }
                        break Ok(None);
                    }
                },
            }
        };
        // An acknowledgement read in the same turn as the answer.
        if let Some(receiver) = heard.as_mut() {
            loop {
                match receiver.try_recv() {
                    Ok(notice) if acknowledges(&notice, self.id) => ack(Some(notice)),
                    Ok(_) => {}
                    Err(broadcast::error::TryRecvError::Lagged(_)) => ack(None),
                    Err(_) => break,
                }
            }
        }
        match answer {
            Ok(Some(reply)) => match &reply.error {
                None => ListenEnd::Completed,
                Some(error) => match refused(error) {
                    Refused::NotServed(message) => ListenEnd::NotServed(message),
                    Refused::Other(why) => ListenEnd::Failed(why),
                },
            },
            Ok(None) | Err(Kept::Ended) => ListenEnd::Completed,
            Err(Kept::Down) => ListenEnd::Down,
            Err(Kept::Failed(why)) => ListenEnd::Failed(why),
            Err(Kept::NotOffered(why)) => ListenEnd::NotServed(why.unwrap_or_default()),
        }
    }

    /// Send `request` on the connection's route, holding none of the calls'
    /// slots, and wait for its answer, however long it takes: `None` if its
    /// stream closed with none.
    async fn ask(
        &self,
        request: Message,
        along: &(dyn Fn(Message) + Send + Sync),
    ) -> Result<Option<Message>, Kept> {
        match &self.route {
            // Dropped, the exchange closes the stream, which is how a
            // 2026-07-28 peer is told it is over.
            Route::Direct(peer) => match peer
                .exchange_along(&request, &HeaderMap::new(), along)
                .await
            {
                Ok(answer) => Ok(answer.into_iter().find(|message| {
                    message.is_response()
                        && match &message.id {
                            Some(Id::Num(n)) => *n == self.id,
                            None => true,
                            Some(Id::Str(_)) => false,
                        }
                })),
                Err(e) => Err(self.failed(e)),
            },
            Route::Actor(commands) => {
                let Ok(slot) = Arc::clone(&self.slot).acquire_owned().await else {
                    return Err(Kept::Down);
                };
                let (reply, answer) = oneshot::channel();
                let call = Command::Call {
                    id: self.id,
                    request: Box::new(request),
                    reply,
                    slot,
                    asks: None,
                };
                if commands.send(call).is_err() {
                    return Err(Kept::Down);
                }
                // Given up, it is forgotten, and the actor cancels it: over
                // stdio, how a 2026-07-28 server is told it is over.
                let mut waiting = Waiting {
                    commands,
                    id: self.id,
                    armed: true,
                };
                let answer = answer.await;
                waiting.armed = false;
                match answer {
                    Ok(Ok(reply)) => Ok(Some(reply)),
                    Ok(Err(CallError::Down(_))) | Err(_) => Err(Kept::Down),
                    Ok(Err(e)) => Err(Kept::Failed(format!("failed ({e})"))),
                }
            }
        }
    }

    /// What a transport's `e` makes of the stream: as on a call, a session
    /// the peer ended, or a connection that closed, is the connection down.
    fn failed(&self, e: TransportError) -> Kept {
        match e {
            TransportError::SessionExpired | TransportError::Closed => {
                self.down.set(e.to_string());
                Kept::Down
            }
            e => Kept::Failed(format!("failed ({e})")),
        }
    }
}

/// What the upstream said of a stream it keeps for MCPdef.
enum Said {
    /// It is open: its acknowledgement, unless a subscriber that fell behind
    /// dropped it.
    Acknowledged(Option<Message>),
    /// It is over: a `notifications/cancelled` naming it.
    Cancelled,
}

/// Whether `notice` acknowledges stream `id`: it names that subscription, or
/// names none, as a lenient upstream's may. A connection may have more than
/// one stream open, each acknowledged under its own id.
fn acknowledges(notice: &Message, id: i64) -> bool {
    if notice.method() != Some(method::SUBSCRIPTIONS_ACKNOWLEDGED) {
        return false;
    }
    let named = notice
        .params
        .as_ref()
        .and_then(|params| params.get("_meta"))
        .and_then(|meta| meta.get(meta_key::SUBSCRIPTION_ID));
    match named {
        None => true,
        Some(named) => {
            named.as_i64() == Some(id) || named.as_str() == Some(id.to_string().as_str())
        }
    }
}

/// The next thing `heard` brings that the upstream says of stream `id`;
/// never, with no subscription. One that fell behind may have missed its
/// acknowledgement, and is taken to have seen it: the word that follows costs
/// no more than a re-list.
async fn said(heard: &mut Option<broadcast::Receiver<Message>>, id: i64) -> Said {
    let Some(receiver) = heard else {
        return std::future::pending().await;
    };
    loop {
        match receiver.recv().await {
            Ok(notice) if acknowledges(&notice, id) => return Said::Acknowledged(Some(notice)),
            Ok(notice) => {
                if notice.method() == Some(method::CANCELLED)
                    && notice
                        .params
                        .as_ref()
                        .and_then(|params| params.get("requestId"))
                        .and_then(Value::as_i64)
                        == Some(id)
                {
                    return Said::Cancelled;
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => return Said::Acknowledged(None),
            Err(broadcast::error::RecvError::Closed) => return std::future::pending().await,
        }
    }
}

/// How an upstream refused a `subscriptions/listen`, from its error answer.
enum Refused {
    /// `-32601`: it serves none. What it said, quoted.
    NotServed(String),
    /// Anything else: why, as one line.
    Other(String),
}

fn refused(error: &Value) -> Refused {
    let code = error.get("code").and_then(Value::as_i64);
    let message = error.get("message").and_then(Value::as_str);
    let message = quoted(message.unwrap_or("no reason given"));
    match code {
        Some(error_code::METHOD_NOT_FOUND) => Refused::NotServed(message),
        _ => Refused::Other(format!(
            "was refused ({}: {message})",
            code.map_or_else(|| "no code".into(), |c| c.to_string())
        )),
    }
}

/// `text`, an upstream's, as one line of a diagnostic: quoted, its control
/// characters escaped, and cut to 200 characters.
fn quoted(text: &str) -> String {
    let cut: String = text.chars().take(200).collect();
    if cut.len() < text.len() {
        format!("{cut:?}…")
    } else {
        format!("{cut:?}")
    }
}

/// Cancels a direct call whose caller stopped waiting, when its upstream needs
/// telling: one that does not read a closed stream as the cancellation. It
/// takes a place in `room` until told, or until [`CANCEL_WITHIN`] passes, and
/// with no place free, the upstream goes untold.
struct Stopping<'a> {
    peer: &'a Arc<dyn Exchange>,
    room: &'a Arc<Semaphore>,
    id: i64,
    armed: bool,
}

impl Drop for Stopping<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(place) = Arc::clone(self.room).try_acquire_owned() else {
            return;
        };
        let (peer, cancelled) = (Arc::clone(self.peer), cancelled(self.id));
        // Without a runtime (it is shutting down) there is no one to tell.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _place = place;
                let _ = tokio::time::timeout(CANCEL_WITHIN, peer.exchange(&cancelled)).await;
            });
        }
    }
}

/// Tells the actor to forget a call whose caller stopped waiting.
struct Waiting<'a> {
    commands: &'a mpsc::UnboundedSender<Command>,
    id: i64,
    armed: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.commands.send(Command::Forget(self.id));
        }
    }
}

/// The calls on a pipe given up on that the upstream has not answered. Told
/// to stop, it may go on with one a while, or for good, and ask its client
/// something for it: so while any is unanswered, no request the upstream
/// sends is taken as any call's ([`UpstreamHandle::call_asking`]).
#[derive(Default)]
struct Abandoned {
    ids: HashSet<i64>,
    /// More were given up on than are kept: one not kept may still be running.
    overflowed: bool,
}

impl Abandoned {
    /// Call `id` was given up on, and the upstream told to stop.
    fn add(&mut self, id: i64) {
        if self.ids.len() >= ABANDONED_KEPT {
            self.overflowed = true;
            return;
        }
        self.ids.insert(id);
    }

    /// The upstream answered `id`, which is over if it was given up on.
    fn answered(&mut self, id: i64) {
        self.ids.remove(&id);
    }

    /// Whether some call given up on may still be running upstream.
    fn any(&self) -> bool {
        self.overflowed || !self.ids.is_empty()
    }
}

/// What answers a request the upstream sends while the calls `waiting` are in
/// flight, if it is one call's own: the hook of the only call in flight, while
/// its caller still waits for it, and no call given up on (`abandoned`) may
/// still be running upstream. `None` otherwise: the connection's answers it.
fn sole_hook(waiting: &HashMap<i64, Waiter>, abandoned: &Abandoned) -> Option<Asks> {
    if waiting.len() != 1 || abandoned.any() {
        return None;
    }
    let waiter = waiting.values().next()?;
    // A caller that stopped waiting has gone, though its `Forget` may not
    // have been read yet: its call is as good as given up on.
    if waiter.reply.is_closed() {
        return None;
    }
    waiter.asks.clone()
}

/// Whether a request whose send failed with `error` may still have reached
/// the upstream: an HTTP failure may come after its body went, as a timeout,
/// a reset, or an answer other than `2xx` does. One the upstream refused for
/// its credentials or its session, or that was never sent (no credentials,
/// an egress rule, TLS), did not.
fn may_have_gone(error: &TransportError) -> bool {
    !matches!(
        error,
        TransportError::Credentials(_)
            | TransportError::Egress(_)
            | TransportError::Tls(_)
            | TransportError::Unauthorized(_)
            | TransportError::SessionExpired
            | TransportError::Spawn { .. }
            | TransportError::Sandbox(_)
    )
}

/// The task that owns the transport.
struct Actor {
    /// The upstream's id, for diagnostics.
    name: Arc<str>,
    transport: Box<dyn Transport>,
    /// See [`Transport::replies_inline`].
    inline: bool,
    queue: mpsc::UnboundedReceiver<Command>,
    /// Where an answer to one of the upstream's requests comes back to be
    /// sent: weak, so that the queue still closes with the last handle.
    answers: mpsc::WeakUnboundedSender<Command>,
    /// Calls sent and not yet answered, by private id.
    waiting: HashMap<i64, Waiter>,
    /// Calls given up on that the upstream has not answered.
    abandoned: Abandoned,
    /// What answers the upstream's requests, once set.
    asks: AsksSlot,
    /// The upstream's requests being asked, by their id: aborted when the
    /// upstream cancels one, or the connection ends.
    asking: HashMap<Id, AbortHandle>,
    notifications: Notifications,
    /// The calls waiting that asked for progress, which the handle keeps.
    progress: ProgressCalls,
    down: Arc<DownSignal>,
}

struct Waiter {
    reply: oneshot::Sender<Result<Message, CallError>>,
    /// Given back when the call is answered, fails or is forgotten.
    slot: OwnedSemaphorePermit,
    /// What answers a request the upstream sends while this is the only call
    /// in flight, if the call has one of its own.
    asks: Option<Asks>,
}

impl Waiter {
    /// Give the slot back, then the result, so a caller holding its result
    /// never sees its own call still counted in [`UpstreamHandle::inflight`].
    fn finish(self, result: Result<Message, CallError>) {
        let Waiter { reply, slot, .. } = self;
        drop(slot);
        let _ = reply.send(result);
    }
}

impl Actor {
    async fn run(mut self) {
        let closed: Option<Arc<str>> = loop {
            tokio::select! {
                inbound = self.transport.recv(), if !self.inline => match inbound {
                    Ok(Some(message)) => {
                        if let Some(answer) = self.route(message) {
                            // A failed send means the connection is going, and
                            // the next read says so.
                            let _ = self.transport.send(answer).await;
                        }
                    }
                    Ok(None) => break Some("the upstream closed the connection".into()),
                    // One unreadable message does not end the connection. It may
                    // have been a reply; that call then waits for its timeout.
                    Err(TransportError::Decode(e)) => eprintln!(
                        "mcpdef: upstream '{}': dropping a message that is not JSON-RPC: {e}",
                        self.name
                    ),
                    Err(e) => break Some(e.to_string().into()),
                },
                command = self.queue.recv() => match command {
                    Some(Command::Call { id, request, reply, slot, asks }) => {
                        let gone = self.send(id, *request, Waiter { reply, slot, asks }).await;
                        if let (Err(reason), true) = (gone, self.inline) {
                            // Nothing more can arrive from an inline transport.
                            break Some(reason);
                        }
                    }
                    Some(Command::Forget(id)) => {
                        // Its caller stopped waiting, on a timeout or because
                        // its client went away, so the upstream is told to
                        // stop too, as the revision has such a sender do. A
                        // call already answered has nothing left to cancel.
                        if self.waiting.remove(&id).is_some() {
                            self.abandoned.add(id);
                            let _ = self.transport.send(cancelled(id)).await;
                        }
                    }
                    Some(Command::Release(id)) => {
                        self.waiting.remove(&id);
                    }
                    Some(Command::Answer { id, answer }) => {
                        // One the upstream cancelled meanwhile is not
                        // answered.
                        if self.asking.remove(&id).is_some() {
                            let _ = self.transport.send(answer).await;
                        }
                    }
                    Some(Command::Notify { notice, place }) => {
                        // Nothing answers it, and a send that fails fails
                        // no call.
                        let _ = self.transport.send(*notice).await;
                        drop(place);
                    }
                    // Every handle is gone, so nobody is waiting.
                    None => break None,
                },
            }
        };
        for (_, asked) in self.asking.drain() {
            asked.abort();
        }
        if let Some(closed) = closed {
            // The first reason recorded wins: a failed send may have found the
            // connection gone before the end of its stream was read.
            let reason = self.down.set(closed);
            self.queue.close();
            for (_, waiter) in self.waiting.drain() {
                waiter.finish(Err(CallError::Down(Arc::clone(&reason))));
            }
        }
        let _ = self.transport.close().await;
    }

    /// Write one call's request to the upstream, and for an inline transport,
    /// collect the reply that writing it produced.
    ///
    /// `Err` means the connection is gone, and says why. The reason is recorded
    /// at once, so later calls fail without being sent, but the actor keeps
    /// reading: replies the upstream sent before it went may still be buffered,
    /// and their callers get them.
    async fn send(&mut self, id: i64, request: Message, waiter: Waiter) -> Result<(), Arc<str>> {
        if waiter.reply.is_closed() {
            // Its caller stopped waiting before its turn came: send nothing.
            return Ok(());
        }
        if let Some(reason) = self.down.get() {
            waiter.finish(Err(CallError::Down(Arc::clone(reason))));
            return Ok(());
        }
        self.waiting.insert(id, waiter);
        match self.transport.send(request).await {
            Ok(()) => {}
            // A closed peer, or a pipe that can no longer be written: every
            // later send would fail the same way.
            Err(e @ (TransportError::Closed | TransportError::Io(_))) => {
                let reason = self.down.set(e.to_string());
                if let Some(waiter) = self.waiting.remove(&id) {
                    waiter.finish(Err(CallError::Down(Arc::clone(&reason))));
                }
                return Err(reason);
            }
            Err(e) => {
                // It may have reached the upstream all the same, and be
                // running there: until the upstream answers it, it counts as
                // a call given up on.
                if may_have_gone(&e) {
                    self.abandoned.add(id);
                }
                self.fail(id, failed(e));
                return Ok(());
            }
        }
        if self.inline {
            loop {
                match self.transport.recv().await {
                    Ok(Some(message)) => {
                        if let Some(answer) = self.route(message) {
                            let _ = self.transport.send(answer).await;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        self.fail(id, failed(e));
                        break;
                    }
                }
            }
            // Everything the request produced has been routed. If none of it was
            // the reply, none is coming.
            self.fail(
                id,
                CallError::Failed("the upstream returned no reply".into()),
            );
        }
        Ok(())
    }

    /// Hand a message from the upstream to whoever is waiting for it, and
    /// return what to send back: the answer to a request the upstream made.
    fn route(&mut self, message: Message) -> Option<Message> {
        if message.is_response() {
            // Only numeric private ids were ever sent. Any other id, and any id
            // no longer waited on, is dropped.
            if let Some(Id::Num(id)) = message.id {
                if let Some(waiter) = self.waiting.remove(&id) {
                    waiter.finish(Ok(message));
                } else {
                    // A call given up on is over once answered.
                    self.abandoned.answered(id);
                }
            }
        } else if message.is_notification() {
            // The upstream gives up on a request of its own that is being
            // asked: it is dropped, and nothing goes back.
            if message.method() == Some(method::CANCELLED) {
                let named = message
                    .params
                    .as_ref()
                    .and_then(|params| params.get("requestId"))
                    .and_then(|id| serde_json::from_value::<Id>(id.clone()).ok());
                if let Some(asked) = named.and_then(|id| self.asking.remove(&id)) {
                    asked.abort();
                }
            }
            // A pipe carries no call's own answer stream, so only progress
            // finds its call here, and only while the call still waits: once
            // its reply is routed, its caller may not have resumed yet, and
            // progress after the reply is over.
            let over = message.method() == Some(method::PROGRESS)
                && progress_token(&message).is_some_and(|id| !self.waiting.contains_key(&id));
            if !over {
                hand_on(message, &self.progress, &self.notifications, None);
            }
        } else if !self.inline {
            // A request of the upstream's own (elicitation, sampling, roots)
            // is asked of what answers them, if there is one, off this loop:
            // its answer may take a person minutes. A pipe does not say which
            // call it is for: it is the call's, if that is the only one in
            // flight and has a hook of its own, and otherwise the
            // connection's. Never a guess at one of several, counting those
            // given up on that the upstream may still be running.
            let asks = sole_hook(&self.waiting, &self.abandoned)
                .or_else(|| self.asks.get().cloned())
                .filter(|_| message.method() != Some(method::PING));
            if let (Some(asks), Some(id)) = (asks, message.id.clone()) {
                let answers = self.answers.clone();
                let asked = id.clone();
                let task = tokio::spawn(async move {
                    let answer = asks(message).await;
                    if let Some(answers) = answers.upgrade() {
                        let _ = answers.send(Command::Answer { id: asked, answer });
                    }
                });
                if let Some(earlier) = self.asking.insert(id, task.abort_handle()) {
                    earlier.abort();
                }
                return None;
            }
            // Otherwise it, or a ping, is answered at once: it is relayed to
            // no client. An inline peer's is not: the call that made it has
            // run to its end.
            let answer = answer_request(&message);
            if answer.is_some() {
                note_refused(&self.name, &message);
            }
            return answer;
        }
        None
    }

    /// Fail call `id` without taking the upstream down, if it is still waiting.
    fn fail(&mut self, id: i64, why: CallError) {
        if let Some(waiter) = self.waiting.remove(&id) {
            waiter.finish(Err(why));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hook that answers with what it was asked.
    fn echo() -> Asks {
        Arc::new(|request: Message| Box::pin(async move { request }))
    }

    /// A call in flight, with `asks` of its own, and its caller's end.
    fn waiter(asks: Option<Asks>) -> (Waiter, oneshot::Receiver<Result<Message, CallError>>) {
        let (reply, caller) = oneshot::channel();
        let slot = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        (Waiter { reply, slot, asks }, caller)
    }

    #[test]
    fn a_request_is_the_only_calls_while_its_caller_waits_for_it() {
        let none = Abandoned::default();
        let (only, caller) = waiter(Some(echo()));
        let waiting = HashMap::from([(1, only)]);
        assert!(sole_hook(&waiting, &none).is_some());

        let mut given_up = Abandoned::default();
        given_up.add(7);
        assert!(
            sole_hook(&waiting, &given_up).is_none(),
            "one given up on may be asking"
        );

        // Its caller went, and its `Forget` is on its way.
        drop(caller);
        assert!(sole_hook(&waiting, &none).is_none());

        let (bare, _caller) = waiter(None);
        assert!(sole_hook(&HashMap::from([(1, bare)]), &none).is_none());
        let ((one, _a), (two, _b)) = (waiter(Some(echo())), waiter(Some(echo())));
        assert!(sole_hook(&HashMap::from([(1, one), (2, two)]), &none).is_none());
    }

    #[test]
    fn a_failed_send_may_have_gone_unless_it_never_left() {
        assert!(may_have_gone(&TransportError::Http("timed out".into())));
        assert!(may_have_gone(&TransportError::Decode("?".into())));
        for never in [
            TransportError::Credentials("none".into()),
            TransportError::Egress("blocked".into()),
            TransportError::Tls("bad".into()),
            TransportError::Unauthorized("url".into()),
            TransportError::SessionExpired,
            TransportError::Sandbox("no".into()),
        ] {
            assert!(!may_have_gone(&never), "{never}");
        }
    }

    #[test]
    fn a_call_given_up_on_counts_until_it_is_answered() {
        let mut abandoned = Abandoned::default();
        assert!(!abandoned.any());
        abandoned.add(7);
        assert!(abandoned.any());
        abandoned.answered(8);
        assert!(abandoned.any(), "another call's answer ends nothing");
        abandoned.answered(7);
        assert!(!abandoned.any());
    }

    #[test]
    fn past_the_calls_kept_one_given_up_on_counts_for_good() {
        let mut abandoned = Abandoned::default();
        let kept = i64::try_from(ABANDONED_KEPT).unwrap();
        for id in 0..kept {
            abandoned.add(id);
        }
        for id in 0..kept {
            abandoned.answered(id);
        }
        assert!(!abandoned.any(), "as many as are kept are all kept");
        for id in 0..=kept {
            abandoned.add(id);
        }
        for id in 0..=kept {
            abandoned.answered(id);
        }
        assert!(abandoned.any(), "one not kept may still be running");
    }
}
