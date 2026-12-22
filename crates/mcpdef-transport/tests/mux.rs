// SPDX-License-Identifier: Apache-2.0
//! `UpstreamHandle`: many calls over one upstream connection.
//!
//! Most tests drive the upstream by hand through the far end of a duplex pair,
//! so they choose exactly when each reply goes out.

use async_trait::async_trait;
use mcpdef_core::{Id, Message};
use mcpdef_transport::{
    duplex_pair, Acknowledged, Asking, CallError, Duplex, Exchange, HandleOptions, Hearing, Listen,
    ListenEnd, Transport, TransportError, UpstreamHandle,
};
use reqwest::header::HeaderMap;
use serde_json::json;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

fn upstream(max_inflight: usize) -> (UpstreamHandle, Duplex) {
    let (near, far) = duplex_pair();
    (
        UpstreamHandle::spawn("mock", Box::new(near), max_inflight),
        far,
    )
}

/// A request from a caller using `id`, tagged so its reply can be recognised.
fn req(id: i64, tag: &str) -> Message {
    Message::request(Id::Num(id), "tools/call", Some(json!({ "tag": tag })))
}

/// The upstream's reply to `request`: same id, echoing its tag.
fn echo(request: &Message) -> Message {
    let tag = request.params.as_ref().unwrap()["tag"].clone();
    Message::result(request.id.clone().unwrap(), json!({ "tag": tag }))
}

fn tag(reply: &Message) -> &str {
    reply.result.as_ref().unwrap()["tag"].as_str().unwrap()
}

async fn next(far: &mut Duplex) -> Message {
    far.recv().await.unwrap().expect("a request")
}

/// The next thing the upstream hears is that `sent` is cancelled, under the id
/// it went up with: what a caller that stopped waiting has it told.
async fn cancelled_for(far: &mut Duplex, sent: &Message) {
    let cancelled = tokio::time::timeout(Duration::from_secs(10), next(far))
        .await
        .expect("the upstream is told");
    assert_eq!(
        cancelled.method(),
        Some("notifications/cancelled"),
        "{cancelled:?}"
    );
    assert_eq!(
        cancelled.params.unwrap()["requestId"],
        json!(sent.id.clone().unwrap())
    );
}

fn spawn_call(
    up: &UpstreamHandle,
    request: Message,
    timeout: Option<Duration>,
) -> tokio::task::JoinHandle<Result<Message, CallError>> {
    let up = up.clone();
    tokio::spawn(async move { up.call(request, timeout).await })
}

#[tokio::test]
async fn replies_in_any_order_reach_their_own_callers() {
    let (up, mut far) = upstream(16);
    // Both callers use id 1, as two downstream clients would.
    let a = spawn_call(&up, req(1, "a"), None);
    let b = spawn_call(&up, req(1, "b"), None);
    let first = next(&mut far).await;
    let second = next(&mut far).await;
    assert_ne!(
        first.id, second.id,
        "each request goes out under its own id"
    );
    assert!(matches!(first.id, Some(Id::Num(n)) if n >= 100));

    far.send(echo(&second)).await.unwrap();
    far.send(echo(&first)).await.unwrap();
    let (a, b) = (a.await.unwrap().unwrap(), b.await.unwrap().unwrap());
    assert_eq!((tag(&a), a.id.clone()), ("a", Some(Id::Num(1))));
    assert_eq!((tag(&b), b.id.clone()), ("b", Some(Id::Num(1))));
    assert_eq!(up.inflight(), 0);
}

#[tokio::test]
async fn an_error_reply_is_a_reply() {
    let (up, mut far) = upstream(16);
    let call = spawn_call(
        &up,
        Message::request(Id::Str("s".into()), "nope", None),
        None,
    );
    let sent = next(&mut far).await;
    far.send(Message::error(sent.id.unwrap(), -32601, "method not found"))
        .await
        .unwrap();
    let reply = call.await.unwrap().unwrap();
    assert_eq!(reply.id, Some(Id::Str("s".into())));
    assert_eq!(reply.error.unwrap()["code"], -32601);
}

#[tokio::test(start_paused = true)]
async fn a_reply_after_its_timeout_is_dropped_not_misrouted() {
    let (up, mut far) = upstream(16);
    let limit = Duration::from_millis(50);
    assert_eq!(
        up.call(req(7, "late"), Some(limit)).await,
        Err(CallError::Timeout(limit))
    );
    let stale = next(&mut far).await;
    cancelled_for(&mut far, &stale).await;

    let waiting = spawn_call(&up, req(7, "next"), None);
    let fresh = next(&mut far).await;
    // The late reply arrives while the next call, with the same caller id, waits.
    far.send(echo(&stale)).await.unwrap();
    far.send(echo(&fresh)).await.unwrap();
    let got = waiting.await.unwrap().unwrap();
    assert_eq!((tag(&got), got.id.clone()), ("next", Some(Id::Num(7))));
    assert_eq!(up.inflight(), 0);
}

#[tokio::test]
async fn requests_from_the_upstream_are_not_taken_for_replies() {
    let (up, mut far) = upstream(16);
    let call = spawn_call(&up, req(1, "a"), None);
    let sent = next(&mut far).await;
    // A server-to-client request that happens to reuse the call's id, and stray
    // replies to ids nobody sent.
    far.send(Message::request(
        sent.id.clone().unwrap(),
        "sampling/createMessage",
        None,
    ))
    .await
    .unwrap();
    for stray in [Id::Num(-1), Id::Num(0), Id::Num(99), Id::Str("100".into())] {
        far.send(Message::result(stray, json!({ "tag": "stray" })))
            .await
            .unwrap();
    }
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "a");
}

#[tokio::test]
async fn notifications_reach_every_subscriber_in_order() {
    let (up, mut far) = upstream(16);
    let mut subscribers = [up.subscribe(), up.subscribe()];
    let call = spawn_call(&up, req(1, "a"), None);
    let sent = next(&mut far).await;
    for n in 0..3 {
        far.send(Message::notification(
            "notifications/resources/updated",
            Some(json!({ "n": n })),
        ))
        .await
        .unwrap();
    }
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "a");
    for sub in &mut subscribers {
        for n in 0..3 {
            let note = sub.recv().await.unwrap();
            assert_eq!(note.method(), Some("notifications/resources/updated"));
            assert_eq!(note.params.unwrap()["n"], n);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn calls_beyond_the_cap_wait_for_a_slot() {
    let (up, mut far) = upstream(2);
    let calls: Vec<_> = ["a", "b", "c"]
        .iter()
        .map(|t| spawn_call(&up, req(1, t), None))
        .collect();
    let first = next(&mut far).await;
    let second = next(&mut far).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), far.recv())
            .await
            .is_err(),
        "a third request must wait while two are unanswered"
    );
    assert_eq!(up.inflight(), 2);
    far.send(echo(&first)).await.unwrap();
    let third = next(&mut far).await;
    far.send(echo(&second)).await.unwrap();
    far.send(echo(&third)).await.unwrap();
    let mut tags: Vec<String> = Vec::new();
    for call in calls {
        tags.push(tag(&call.await.unwrap().unwrap()).to_string());
    }
    assert_eq!(tags, ["a", "b", "c"]);
    assert_eq!(up.inflight(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_stops_waiting_gives_its_slot_back() {
    let (up, mut far) = upstream(1);
    let limit = Duration::from_millis(50);
    assert_eq!(
        up.call(req(1, "abandoned"), Some(limit)).await,
        Err(CallError::Timeout(limit))
    );
    let never_answered = next(&mut far).await;
    cancelled_for(&mut far, &never_answered).await;
    // The only slot is free again, so the next call goes out.
    let call = spawn_call(&up, req(2, "next"), None);
    let sent = next(&mut far).await;
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "next");

    // Dropping a call's future mid-wait gives its slot back too.
    let dropped = spawn_call(&up, req(3, "dropped"), None);
    let abandoned = next(&mut far).await;
    dropped.abort();
    assert!(dropped.await.unwrap_err().is_cancelled());
    cancelled_for(&mut far, &abandoned).await;
    let call = spawn_call(&up, req(4, "after"), None);
    let sent = next(&mut far).await;
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "after");
    assert_eq!(up.inflight(), 0);
}

#[tokio::test]
async fn a_closed_connection_fails_waiting_and_later_calls_as_down() {
    let (up, mut far) = upstream(16);
    let call = spawn_call(&up, req(1, "a"), None);
    let _sent = next(&mut far).await;
    drop(far);
    let reason = "the upstream closed the connection";
    assert_eq!(call.await.unwrap(), Err(CallError::Down(reason.into())));
    // Later calls fail at once, with no timeout to wait out.
    assert_eq!(
        up.call(req(2, "b"), None).await,
        Err(CallError::Down(reason.into()))
    );
    assert_eq!(up.down_reason().as_deref(), Some(reason));
    assert_eq!(up.inflight(), 0);
}

/// A notification already waiting when the handle takes the transport over
/// reaches a receiver made with the handle, and the receiver closes with the
/// last handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listening_handle_hears_what_was_waiting_and_closes_with_the_last_handle() {
    let (near, mut far) = duplex_pair();
    far.send(Message::notification(
        "notifications/tools/list_changed",
        None,
    ))
    .await
    .unwrap();
    let (up, mut notices) =
        UpstreamHandle::spawn_listening("mock", Box::new(near), HandleOptions::default());
    let note = notices.recv().await.unwrap();
    assert_eq!(note.method(), Some("notifications/tools/list_changed"));
    let other = up.clone();
    drop(up);
    far.send(Message::notification(
        "notifications/resources/updated",
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        notices.recv().await.unwrap().method(),
        Some("notifications/resources/updated")
    );
    drop(other);
    assert!(matches!(
        notices.recv().await,
        Err(tokio::sync::broadcast::error::RecvError::Closed)
    ));
}

/// A transport with a concurrent side, holding what came before the handle
/// took it over, as a Streamable HTTP client holds the rest of the answer to
/// the opening's last request. Nothing more ever comes on it.
struct Held(VecDeque<Message>);

#[async_trait]
impl Transport for Held {
    async fn send(&mut self, _: Message) -> Result<(), TransportError> {
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        match self.0.pop_front() {
            Some(message) => Ok(Some(message)),
            None => std::future::pending().await,
        }
    }

    fn concurrent(&self) -> Option<Arc<dyn Exchange>> {
        Some(Arc::new(Echoes))
    }
}

/// A concurrent side that echoes each request.
struct Echoes;

#[async_trait]
impl Exchange for Echoes {
    async fn exchange(&self, request: &Message) -> Result<Vec<Message>, TransportError> {
        Ok(vec![echo(request)])
    }
}

/// A handle that calls a transport's concurrent side never reads the transport
/// itself, so it hands the notifications the transport already holds to a
/// receiver made with it as it takes it over. What else it holds is dropped.
#[tokio::test]
async fn a_direct_handle_hands_on_the_notifications_its_transport_held() {
    let note = Message::notification("notifications/tools/list_changed", None);
    let stray = Message::result(Id::Num(1), json!({}));
    // Progress held from the opening is for no call that is waiting.
    let early = progress(json!(100), 1);
    let held = Held(VecDeque::from([stray, early, note.clone()]));
    let (up, mut notices) =
        UpstreamHandle::spawn_listening("mock", Box::new(held), HandleOptions::default());
    assert_eq!(notices.try_recv().unwrap(), note);
    assert!(
        notices.try_recv().is_err(),
        "a reply is no notification, and the progress was for no call"
    );
    let reply = up.call(req(7, "direct"), None).await.unwrap();
    assert_eq!(tag(&reply), "direct");
}

/// A connection whose concurrent side answers each listen at once, with this
/// much word between its acknowledgement and its completion, as a peer that
/// reads its whole answer before handing any of it on does.
struct Floods(usize);

#[async_trait]
impl Transport for Floods {
    async fn send(&mut self, _: Message) -> Result<(), TransportError> {
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        std::future::pending().await
    }

    fn concurrent(&self) -> Option<Arc<dyn Exchange>> {
        Some(Arc::new(Flood(self.0)))
    }
}

/// Answers a `subscriptions/listen` with its acknowledgement, this many
/// resource updates, and its completion: all handed on in one turn.
struct Flood(usize);

#[async_trait]
impl Exchange for Flood {
    async fn exchange(&self, request: &Message) -> Result<Vec<Message>, TransportError> {
        let id = request.id.clone().unwrap();
        let meta = json!({ "_meta": { "io.modelcontextprotocol/subscriptionId": id } });
        let mut answer = vec![Message::notification(
            "notifications/subscriptions/acknowledged",
            Some(meta),
        )];
        answer.extend((0..self.0).map(|n| {
            Message::notification(
                "notifications/resources/updated",
                Some(json!({ "uri": format!("file:///{n}") })),
            )
        }));
        answer.push(Message::result(id, json!({ "resultType": "complete" })));
        Ok(answer)
    }
}

/// A listen acknowledged in the same turn as its answer still opened: the
/// word an opening is followed by is handed on. With a little word, the
/// acknowledgement is read after the answer. With more than the keeper's
/// subscription holds, it is what fell behind: it came first.
#[tokio::test]
async fn a_listen_acknowledged_in_the_same_turn_as_its_answer_catches_up() {
    for word in [3, 100] {
        let (up, mut notices) = UpstreamHandle::spawn_listening(
            "mock",
            Box::new(Floods(word)),
            HandleOptions::default(),
        );
        let listen = Message::request(
            Id::Num(0),
            "subscriptions/listen",
            Some(json!({ "notifications": { "toolsListChanged": true } })),
        );
        up.hear(Hearing {
            asking: Asking::Listen(listen),
            catch_up: vec![Message::notification(
                "notifications/tools/list_changed",
                None,
            )],
        });
        let caught_up = async {
            loop {
                match notices.recv().await {
                    Ok(notice) if notice.method() == Some("notifications/tools/list_changed") => {
                        return;
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(closed) => panic!("{closed}"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(2), caught_up)
            .await
            .unwrap_or_else(|_| {
                panic!("with {word} more, the opening was not followed by its word")
            });
    }
}

#[tokio::test]
async fn dropping_the_last_handle_closes_the_transport() {
    let (up, mut far) = upstream(16);
    let other = up.clone();
    drop(up);
    let call = spawn_call(&other, req(1, "a"), None);
    let sent = next(&mut far).await;
    far.send(echo(&sent)).await.unwrap();
    call.await.unwrap().unwrap();
    drop(other);
    assert!(far.recv().await.unwrap().is_none());
}

#[tokio::test]
async fn a_notification_cannot_be_called() {
    let (up, _far) = upstream(16);
    let err = up
        .call(
            Message::notification("notifications/initialized", None),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CallError::Failed(_)), "{err:?}");
    assert_eq!(up.inflight(), 0);
}

/// A duplex end whose sends wait for a permit, and which can fail a send or
/// turn a marked message into an unreadable one.
struct Scripted {
    inner: Duplex,
    gate: Arc<Semaphore>,
}

#[async_trait]
impl Transport for Scripted {
    async fn send(&mut self, msg: Message) -> Result<(), TransportError> {
        self.gate.acquire().await.unwrap().forget();
        if msg.params.as_ref().is_some_and(|p| p["tag"] == "boom") {
            return Err(TransportError::Http("POST returned 500".into()));
        }
        self.inner.send(msg).await
    }

    async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        match self.inner.recv().await? {
            Some(m) if m.method() == Some("test/garbage") => {
                Err(TransportError::Decode("expected value at line 1".into()))
            }
            other => Ok(other),
        }
    }
}

fn scripted(max_inflight: usize, permits: usize) -> (UpstreamHandle, Duplex, Arc<Semaphore>) {
    let (near, far) = duplex_pair();
    let gate = Arc::new(Semaphore::new(permits));
    let transport = Scripted {
        inner: near,
        gate: Arc::clone(&gate),
    };
    (
        UpstreamHandle::spawn("scripted", Box::new(transport), max_inflight),
        far,
        gate,
    )
}

#[tokio::test(start_paused = true)]
async fn a_call_abandoned_before_its_turn_is_never_sent() {
    let (up, mut far, gate) = scripted(16, 0);
    // The actor is stuck sending the first request, so the second waits behind it.
    let first = spawn_call(&up, req(1, "first"), None);
    tokio::task::yield_now().await;
    let limit = Duration::from_millis(50);
    assert_eq!(
        up.call(req(2, "abandoned"), Some(limit)).await,
        Err(CallError::Timeout(limit))
    );
    gate.add_permits(2);
    let sent = next(&mut far).await;
    assert_eq!(sent.params.as_ref().unwrap()["tag"], "first");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), far.recv())
            .await
            .is_err(),
        "the abandoned request must not be sent"
    );
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&first.await.unwrap().unwrap()), "first");
    assert_eq!(up.inflight(), 0);
}

/// A notification goes up in turn with the calls. With sixteen on their way,
/// one more is not sent: each says only that something changed, which those
/// on their way say already.
#[tokio::test]
async fn a_notification_past_those_on_their_way_is_not_sent() {
    let (up, mut far, gate) = scripted(16, 0);
    let changed = |n: usize| {
        Message::notification("notifications/roots/list_changed", Some(json!({ "n": n })))
    };
    for n in 0..17 {
        up.notify(changed(n));
    }
    let call = spawn_call(&up, req(1, "after"), None);
    gate.add_permits(100);
    for n in 0..16 {
        let sent = next(&mut far).await;
        assert_eq!(sent, changed(n));
    }
    let sent = next(&mut far).await;
    assert_eq!(sent.params.as_ref().unwrap()["tag"], "after", "{sent:?}");
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "after");
    // Sent, they are on their way no more.
    up.notify(changed(17));
    assert_eq!(next(&mut far).await, changed(17));
}

#[tokio::test]
async fn a_failed_send_fails_only_that_call() {
    let (up, mut far, _gate) = scripted(16, 100);
    assert_eq!(
        up.call(req(1, "boom"), None).await,
        Err(CallError::Failed("http: POST returned 500".into()))
    );
    let call = spawn_call(&up, req(2, "fine"), None);
    let sent = next(&mut far).await;
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "fine");
    assert_eq!(up.down_reason(), None);
}

#[tokio::test]
async fn an_unreadable_message_is_skipped() {
    let (up, mut far, _gate) = scripted(16, 100);
    let call = spawn_call(&up, req(1, "a"), None);
    let sent = next(&mut far).await;
    far.send(Message::notification("test/garbage", None))
        .await
        .unwrap();
    far.send(echo(&sent)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "a");
    assert_eq!(up.down_reason(), None);
}

/// Like the in-process sandboxes: each reply is produced by the `send` that
/// carries its request, and `recv` returns `None` once nothing is queued.
#[derive(Default)]
struct Inline {
    inbox: VecDeque<Message>,
    running: Arc<Mutex<usize>>,
}

#[async_trait]
impl Transport for Inline {
    async fn send(&mut self, msg: Message) -> Result<(), TransportError> {
        *self.running.lock().unwrap() += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(*self.running.lock().unwrap(), 1, "one request at a time");
        *self.running.lock().unwrap() -= 1;
        match msg.params.as_ref().map(|p| p["tag"].clone()) {
            Some(t) if t == "trap" => Err(TransportError::Sandbox("all fuel consumed".into())),
            Some(t) if t == "silent" => Ok(()),
            _ => {
                self.inbox.push_back(echo(&msg));
                Ok(())
            }
        }
    }

    async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        Ok(self.inbox.pop_front())
    }

    fn replies_inline(&self) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inline_transport_answers_every_caller_and_fails_only_its_own() {
    let up = UpstreamHandle::spawn("inline", Box::new(Inline::default()), 1);
    let calls: Vec<_> = (0..8)
        .map(|n| spawn_call(&up, req(n, &format!("call-{n}")), None))
        .collect();
    for (n, call) in calls.into_iter().enumerate() {
        let reply = call.await.unwrap().unwrap();
        assert_eq!(tag(&reply), format!("call-{n}"));
        assert_eq!(reply.id, Some(Id::Num(n as i64)));
    }
    // A request that produces no reply fails at once rather than waiting forever.
    assert_eq!(
        up.call(req(1, "silent"), None).await,
        Err(CallError::Failed("the upstream returned no reply".into()))
    );
    assert_eq!(
        up.call(req(1, "trap"), None).await,
        Err(CallError::Failed("sandbox: all fuel consumed".into()))
    );
    // Neither took the upstream down.
    assert_eq!(tag(&up.call(req(1, "after"), None).await.unwrap()), "after");
    assert_eq!(up.down_reason(), None);
    assert_eq!(up.inflight(), 0);
}

/// A send that finds the connection closed takes the upstream down, and the
/// call it was sending fails as down, not as a one-off failure. Replies and
/// notifications the upstream sent before it went still reach their callers.
#[tokio::test(start_paused = true)]
async fn a_send_that_finds_the_connection_gone_still_delivers_what_came_before() {
    let (up, mut far, gate) = scripted(16, 1);
    let mut notes = up.subscribe();
    let answered = spawn_call(&up, req(1, "answered"), None);
    let sent = next(&mut far).await;
    // The actor is now stuck sending the next request.
    let stuck = spawn_call(&up, req(2, "stuck"), None);
    tokio::task::yield_now().await;
    // The upstream answers the first call, says one more thing, and hangs up.
    far.send(echo(&sent)).await.unwrap();
    far.send(Message::notification("notifications/message", None))
        .await
        .unwrap();
    drop(far);
    gate.add_permits(1);

    assert_eq!(
        stuck.await.unwrap(),
        Err(CallError::Down("transport closed".into()))
    );
    assert_eq!(tag(&answered.await.unwrap().unwrap()), "answered");
    assert_eq!(
        notes.recv().await.unwrap().method(),
        Some("notifications/message")
    );
    assert_eq!(up.down_reason().as_deref(), Some("transport closed"));
    assert_eq!(
        up.call(req(3, "later"), None).await,
        Err(CallError::Down("transport closed".into()))
    );
    assert_eq!(up.inflight(), 0);
}

#[tokio::test]
async fn a_watch_wakes_when_the_upstream_goes_down() {
    let (up, far) = upstream(16);
    let watch = up.watch();
    let waiting = tokio::spawn({
        let watch = watch.clone();
        async move { watch.down().await }
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    assert_eq!(watch.reason(), None);
    drop(far);
    let reason = "the upstream closed the connection";
    assert_eq!(&*waiting.await.unwrap(), reason);
    // A watch made after the fact answers at once.
    assert_eq!(&*up.watch().down().await, reason);
    assert_eq!(watch.reason().as_deref(), Some(reason));
}

#[tokio::test]
async fn a_watch_does_not_keep_the_connection_open() {
    let (up, mut far) = upstream(16);
    let watch = up.watch();
    drop(up);
    assert!(
        far.recv().await.unwrap().is_none(),
        "the last handle is gone, so the transport closes"
    );
    // Closing because nobody holds a handle is not going down.
    assert_eq!(watch.reason(), None);
}

#[tokio::test(start_paused = true)]
async fn failures_in_a_row_are_counted_until_a_reply() {
    let (up, mut far, _gate) = scripted(16, 100);
    assert_eq!(up.failures(), 0);
    assert!(matches!(
        up.call(req(1, "boom"), None).await,
        Err(CallError::Failed(_))
    ));
    let limit = Duration::from_millis(50);
    assert_eq!(
        up.call(req(2, "unanswered"), Some(limit)).await,
        Err(CallError::Timeout(limit))
    );
    let unanswered = next(&mut far).await;
    cancelled_for(&mut far, &unanswered).await;
    assert_eq!(up.failures(), 2, "a timeout counts as a failure");
    assert_eq!(up.down_reason(), None, "with no limit, never down");

    let call = spawn_call(&up, req(3, "fine"), None);
    let sent = next(&mut far).await;
    far.send(echo(&sent)).await.unwrap();
    call.await.unwrap().unwrap();
    assert_eq!(up.failures(), 0);
}

#[tokio::test]
async fn a_run_reaching_its_limit_takes_the_upstream_down() {
    let (near, _far) = duplex_pair();
    let gate = Arc::new(Semaphore::new(100));
    let transport = Scripted { inner: near, gate };
    let options = HandleOptions {
        max_inflight: 16,
        trip_after: Some(2),
    };
    let up = UpstreamHandle::spawn_with("scripted", Box::new(transport), options);
    let watch = up.watch();
    for n in 0..2 {
        assert_eq!(
            up.call(req(n, "boom"), None).await,
            Err(CallError::Failed("http: POST returned 500".into()))
        );
    }
    let reason = "2 calls in a row failed; the last: http: POST returned 500";
    assert_eq!(&*watch.down().await, reason);
    assert_eq!(
        up.call(req(3, "fine"), None).await,
        Err(CallError::Down(reason.into()))
    );
}

/// A request from a caller using `id` that asks for progress under `token`.
fn with_progress(id: i64, tag: &str, token: serde_json::Value) -> Message {
    Message::request(
        Id::Num(id),
        "tools/call",
        Some(json!({ "tag": tag, "_meta": { "progressToken": token } })),
    )
}

/// The token `sent` asked for progress under.
fn token_of(sent: &Message) -> serde_json::Value {
    sent.params.as_ref().unwrap()["_meta"]["progressToken"].clone()
}

/// The upstream's progress under `token`.
fn progress(token: serde_json::Value, done: u64) -> Message {
    Message::notification(
        "notifications/progress",
        Some(json!({ "progressToken": token, "progress": done, "total": 2 })),
    )
}

fn spawn_along(
    up: &UpstreamHandle,
    request: Message,
) -> (
    tokio::task::JoinHandle<Result<Message, CallError>>,
    tokio::sync::mpsc::Receiver<Message>,
) {
    let (along, heard) = tokio::sync::mpsc::channel(8);
    let up = up.clone();
    let call = tokio::spawn(async move {
        up.call_along(request, None, &Default::default(), Some(along))
            .await
    });
    (call, heard)
}

#[tokio::test]
async fn progress_reaches_its_call_under_its_clients_token() {
    let (up, mut far) = upstream(16);
    let (call, mut heard) = spawn_along(&up, with_progress(1, "a", json!("client-a")));
    let sent = next(&mut far).await;
    // Up under a private token: the private id the request went up under.
    let Some(Id::Num(private)) = sent.id else {
        panic!("a private id: {sent:?}")
    };
    assert_eq!(token_of(&sent), json!(private));

    far.send(progress(json!(private), 1)).await.unwrap();
    let got = heard.recv().await.expect("the call's progress");
    let params = got.params.unwrap();
    assert_eq!(params["progressToken"], "client-a");
    assert_eq!(params["progress"], 1);

    far.send(echo(&sent)).await.unwrap();
    let reply = call.await.unwrap().unwrap();
    assert_eq!((tag(&reply), reply.id.clone()), ("a", Some(Id::Num(1))));
}

#[tokio::test]
async fn two_clients_tokens_never_meet_upstream() {
    let (up, mut far) = upstream(16);
    // Both clients use token 1 for their progress.
    let (a, mut heard_a) = spawn_along(&up, with_progress(1, "a", json!(1)));
    let (b, mut heard_b) = spawn_along(&up, with_progress(1, "b", json!(1)));
    let first = next(&mut far).await;
    let second = next(&mut far).await;
    assert_ne!(token_of(&first), token_of(&second));

    // Progress for the second, then the first: each reaches only its own.
    far.send(progress(token_of(&second), 1)).await.unwrap();
    far.send(progress(token_of(&first), 2)).await.unwrap();
    let tag_of = |sent: &Message| sent.params.as_ref().unwrap()["tag"].clone();
    let (to_a, to_b) = match tag_of(&first).as_str() {
        Some("a") => (2, 1),
        _ => (1, 2),
    };
    for (heard, done) in [(&mut heard_a, to_a), (&mut heard_b, to_b)] {
        let params = heard.recv().await.unwrap().params.unwrap();
        assert_eq!(
            (params["progressToken"].clone(), params["progress"].clone()),
            (json!(1), json!(done))
        );
    }

    far.send(echo(&first)).await.unwrap();
    far.send(echo(&second)).await.unwrap();
    a.await.unwrap().unwrap();
    b.await.unwrap().unwrap();
    assert!(heard_a.try_recv().is_err() && heard_b.try_recv().is_err());
}

#[tokio::test]
async fn progress_for_a_call_that_cannot_hear_it_goes_nowhere() {
    let (up, mut far) = upstream(16);
    let mut notes = up.subscribe();
    let call = spawn_call(&up, with_progress(1, "a", json!("t")), None);
    let sent = next(&mut far).await;
    // Still up under a private token, so that it never meets another's.
    assert_ne!(token_of(&sent), json!("t"));
    far.send(progress(token_of(&sent), 1)).await.unwrap();
    far.send(echo(&sent)).await.unwrap();
    call.await.unwrap().unwrap();
    // Neither the call nor any subscriber had it.
    assert!(notes.try_recv().is_err(), "progress is not a change");

    // A request that asks for none goes up as it came.
    let plain = req(2, "b");
    let call = spawn_call(&up, plain.clone(), None);
    let sent = next(&mut far).await;
    assert_eq!(sent.params, plain.params);
    far.send(echo(&sent)).await.unwrap();
    call.await.unwrap().unwrap();
}

#[tokio::test]
async fn progress_that_names_no_waiting_call_goes_nowhere() {
    let (up, mut far) = upstream(16);
    let mut notes = up.subscribe();
    let (call, mut heard) = spawn_along(&up, with_progress(1, "a", json!("client-a")));
    let sent = next(&mut far).await;
    // Progress naming a call that never was, while this one waits.
    far.send(progress(json!(999_999), 1)).await.unwrap();
    far.send(progress(json!("someone"), 1)).await.unwrap();
    far.send(echo(&sent)).await.unwrap();
    call.await.unwrap().unwrap();
    // Then progress for the call that is now over, as a late frame would be.
    far.send(progress(token_of(&sent), 2)).await.unwrap();
    // A change after it, so that whatever was going to reach a subscriber has.
    far.send(Message::notification(
        "notifications/tools/list_changed",
        None,
    ))
    .await
    .unwrap();
    let change = notes.recv().await.unwrap();
    assert_eq!(change.method(), Some("notifications/tools/list_changed"));
    assert!(
        notes.try_recv().is_err(),
        "no progress reached a subscriber"
    );
    assert!(heard.try_recv().is_err(), "nor the call, which is over");
}

#[tokio::test]
async fn a_token_that_is_neither_a_string_nor_an_integer_asks_for_nothing() {
    let (up, mut far) = upstream(16);
    for token in [json!(null), json!(1.5), json!({ "t": 1 })] {
        let request = with_progress(1, "a", token.clone());
        let call = spawn_call(&up, request, None);
        let sent = next(&mut far).await;
        assert_eq!(token_of(&sent), token, "it goes up as it came");
        far.send(echo(&sent)).await.unwrap();
        call.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn progress_after_the_reply_is_dropped() {
    let (up, mut far) = upstream(16);
    let (call, mut heard) = spawn_along(&up, with_progress(1, "a", json!("t")));
    let sent = next(&mut far).await;
    // The reply, then progress at once: the actor reads both before the caller
    // has resumed, but the call is over with its reply.
    far.send(echo(&sent)).await.unwrap();
    far.send(progress(token_of(&sent), 2)).await.unwrap();
    call.await.unwrap().unwrap();
    assert!(heard.recv().await.is_none(), "nothing came after the reply");
}

/// A `subscriptions/listen` for `uris`, as the gateway asks one of a
/// 2026-07-28 server for the resources held there.
fn resource_listen(uris: &[&str]) -> Message {
    Message::request(
        Id::Num(0),
        "subscriptions/listen",
        Some(json!({ "notifications": { "resourceSubscriptions": uris } })),
    )
}

/// The upstream's acknowledgement of the listen `sent`, honouring all it
/// asked for, under its subscription.
fn acknowledgement(sent: &Message) -> Message {
    Message::notification(
        "notifications/subscriptions/acknowledged",
        Some(json!({
            "notifications": sent.params.as_ref().unwrap()["notifications"].clone(),
            "_meta": { "io.modelcontextprotocol/subscriptionId": sent.id.clone().unwrap() },
        })),
    )
}

/// Two listens open at once on one connection go up under ids of their own,
/// and each takes only its own acknowledgement. Neither holds one of the
/// calls' places.
#[tokio::test]
async fn two_listens_open_at_once_each_take_only_their_own_acknowledgement() {
    let (up, mut far) = upstream(1);
    let mut first = up.listen(resource_listen(&["file:///a"]));
    let mut second = up.listen(resource_listen(&["file:///b"]));
    assert_ne!(first.id(), second.id());
    let sent = [next(&mut far).await, next(&mut far).await];
    let sent_for = |listen: &Listen| {
        sent.iter()
            .find(|m| m.id == Some(Id::Num(listen.id())))
            .expect("each listen went up under its own id")
            .clone()
    };
    let (to_first, to_second) = (sent_for(&first), sent_for(&second));

    far.send(acknowledgement(&to_second)).await.unwrap();
    let Some(Acknowledged::Said(word)) = within(second.acknowledged()).await else {
        panic!("the second was not acknowledged");
    };
    assert_eq!(
        word.params.unwrap()["notifications"]["resourceSubscriptions"],
        json!(["file:///b"])
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), first.acknowledged())
            .await
            .is_err(),
        "the first took the second's acknowledgement"
    );
    far.send(acknowledgement(&to_first)).await.unwrap();
    assert!(matches!(
        within(first.acknowledged()).await,
        Some(Acknowledged::Said(_))
    ));

    let call = spawn_call(&up, req(1, "while listening"), None);
    let asked = next(&mut far).await;
    far.send(echo(&asked)).await.unwrap();
    assert_eq!(tag(&call.await.unwrap().unwrap()), "while listening");
}

/// A listen let go of is cancelled upstream under the id it went up with, as
/// a call its caller stopped waiting on is.
#[tokio::test]
async fn a_listen_let_go_of_is_cancelled_upstream() {
    let (up, mut far) = upstream(1);
    let mut listen = up.listen(resource_listen(&["file:///a"]));
    let sent = next(&mut far).await;
    far.send(acknowledgement(&sent)).await.unwrap();
    assert!(within(listen.acknowledged()).await.is_some());
    drop(listen);
    cancelled_for(&mut far, &sent).await;
}

/// A listen the upstream answers with `-32601` ends unacknowledged, as one it
/// does not serve.
#[tokio::test]
async fn a_listen_the_upstream_does_not_serve_ends_as_not_served() {
    let (up, mut far) = upstream(1);
    let mut listen = up.listen(resource_listen(&["file:///a"]));
    let sent = next(&mut far).await;
    far.send(Message::error(
        sent.id.clone().unwrap(),
        -32601,
        "no such method",
    ))
    .await
    .unwrap();
    assert!(within(listen.acknowledged()).await.is_none());
    let end = within(listen.ended()).await;
    assert!(matches!(end, ListenEnd::NotServed(_)), "{end:?}");
}

/// A peer whose concurrent side holds each listen open: it hands on the
/// listen's acknowledgement, then waits, counting the exchanges still open.
struct Holds(Arc<AtomicUsize>);

#[async_trait]
impl Transport for Holds {
    async fn send(&mut self, _: Message) -> Result<(), TransportError> {
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        std::future::pending().await
    }

    fn concurrent(&self) -> Option<Arc<dyn Exchange>> {
        Some(Arc::new(Holding(Arc::clone(&self.0))))
    }
}

struct Holding(Arc<AtomicUsize>);

/// One exchange open, counted until it is dropped.
struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

#[async_trait]
impl Exchange for Holding {
    async fn exchange(&self, _: &Message) -> Result<Vec<Message>, TransportError> {
        std::future::pending().await
    }

    async fn exchange_along(
        &self,
        request: &Message,
        _: &HeaderMap,
        along: &(dyn Fn(Message) + Send + Sync),
    ) -> Result<Vec<Message>, TransportError> {
        self.0.fetch_add(1, SeqCst);
        let _open = Open(Arc::clone(&self.0));
        along(acknowledgement(request));
        std::future::pending().await
    }
}

/// Wait until `until` holds.
async fn until(what: &str, until: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !until() {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Over HTTP a listen let go of closes its stream, and the connection's last
/// handle closes those still open: none keeps the connection open.
#[tokio::test]
async fn a_direct_listen_let_go_of_closes_its_stream_and_the_last_handle_closes_the_rest() {
    let open = Arc::new(AtomicUsize::new(0));
    let (up, _notices) = UpstreamHandle::spawn_listening(
        "mock",
        Box::new(Holds(Arc::clone(&open))),
        HandleOptions::default(),
    );
    let mut first = up.listen(resource_listen(&["file:///a"]));
    let mut second = up.listen(resource_listen(&["file:///b"]));
    assert!(within(first.acknowledged()).await.is_some());
    assert!(within(second.acknowledged()).await.is_some());
    assert_eq!(open.load(SeqCst), 2);

    drop(first);
    until("the first's stream closed", || open.load(SeqCst) == 1).await;
    drop(up);
    until("the second's stream closed", || open.load(SeqCst) == 0).await;
    assert_eq!(within(second.ended()).await, ListenEnd::Down);
}

/// `f`, which must be done within ten seconds.
async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .expect("done in time")
}
