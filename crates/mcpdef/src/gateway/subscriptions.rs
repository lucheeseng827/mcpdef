// SPDX-License-Identifier: Apache-2.0
//! `resourceSubscriptions`: the URIs listen streams hold, one upstream
//! subscription for each URI on its server however many streams hold it, and
//! word that one changed carried to each stream that holds it.
//!
//! A stream holds each URI it was granted on the server the URI routes to
//! ([`Holding`]). The first stream to hold a URI on a server wants it
//! subscribed there, and the last to let go of it wants it no more. What keeps
//! a connection's subscriptions in step ([`Gateway::keep_subscribed`]) does
//! as they want: on the 2025-11-25 wire with `resources/subscribe` and
//! `resources/unsubscribe`, and on the 2026-07-28 one with a
//! `subscriptions/listen` of its own naming each. Word that a URI changed
//! rings the bell of each stream that holds it, and the stream reads which.

use super::{clip, lock, Gateway, Governance, Inner, Upstream, URI_KEPT};
use mcpdef_core::wire::WireModel;
use mcpdef_core::{method, Id, Message};
use mcpdef_policy::uri;
use mcpdef_transport::{Acknowledged, Listen, ListenEnd};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::watch;
use tokio::time::Instant;

/// A URI as held: the server it is held on, and its normal form.
pub(super) type Key = (String, String);

/// The longest a `resources/subscribe` or `resources/unsubscribe` of MCPdef's
/// own waits for its answer, or `upstream_timeout_ms` where that is shorter:
/// no client waits on it, and it is asked again if it fails.
const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(30);

/// The first wait before a subscription that failed is asked for again. It
/// doubles each time it fails again, to [`RESUBSCRIBE_WAIT_MOST`].
const RESUBSCRIBE_WAIT_FIRST: Duration = Duration::from_secs(1);
const RESUBSCRIBE_WAIT_MOST: Duration = Duration::from_secs(60);

/// A listen of MCPdef's own that lasted this long ended as streams do, and is
/// opened again at once, as W6's are.
const LISTEN_LASTED: Duration = Duration::from_secs(5);

/// Whether `up` tells of a resource changing once asked, and so whether a
/// listen may hold a URI on it: a connection that says it does
/// (`capabilities.resources.subscribe`). A 2025-11-25 one is asked with
/// `resources/subscribe`, and a 2026-07-28 one on a `subscriptions/listen` of
/// MCPdef's own.
pub(super) fn tells(up: &Upstream) -> bool {
    up.offers.resources_subscribe
}

/// The URIs listen streams hold.
#[derive(Default)]
pub(super) struct Subscriptions {
    /// Those held on each server, by normal form.
    servers: HashMap<String, HashMap<String, Entry>>,
    /// What wakes each server's [`Subscriber`] as the URIs held there change:
    /// moved as one is first held there, and as the last stream that held one
    /// lets go of it. Kept once made, so that a subscriber made before any
    /// URI is held on its server hears of the first.
    wanted: HashMap<String, watch::Sender<u64>>,
}

/// One URI held on one server.
#[derive(Default)]
struct Entry {
    /// How many times its server has said it changed, as heard: what a
    /// stream that holds it compares with what it last told.
    updates: u64,
    /// The bell of each stream that holds it, by the stream's serial.
    holders: HashMap<u64, Arc<watch::Sender<u64>>>,
}

impl Entry {
    /// Its server said it changed: count it, and ring each stream that holds
    /// it.
    fn ring(&mut self) {
        self.updates += 1;
        for bell in self.holders.values() {
            bell.send_modify(|rung| *rung = rung.wrapping_add(1));
        }
    }
}

impl Subscriptions {
    /// Stream `serial` holds `keys`, its `bell` rung as any of them changes.
    /// How many updates each has had, which the stream starts from. Each
    /// server on which one is now held for the first time is woken.
    fn hold(&mut self, serial: u64, keys: &[Key], bell: &Arc<watch::Sender<u64>>) -> Vec<u64> {
        let mut counts = Vec::with_capacity(keys.len());
        for (server, uri) in keys {
            let on = self.servers.entry(server.clone()).or_default();
            let fresh = !on.contains_key(uri);
            let entry = on.entry(uri.clone()).or_default();
            entry.holders.insert(serial, Arc::clone(bell));
            counts.push(entry.updates);
            if fresh {
                wake(&self.wanted, server);
            }
        }
        counts
    }

    /// Stream `serial` lets go of `keys`. Each server on which one is now
    /// held by none is woken.
    fn release(&mut self, serial: u64, keys: &[Key]) {
        for (server, uri) in keys {
            let Some(on) = self.servers.get_mut(server) else {
                continue;
            };
            let Some(entry) = on.get_mut(uri) else {
                continue;
            };
            entry.holders.remove(&serial);
            if entry.holders.is_empty() {
                on.remove(uri);
                if on.is_empty() {
                    self.servers.remove(server);
                }
                wake(&self.wanted, server);
            }
        }
    }

    fn entry(&self, (server, uri): &Key) -> Option<&Entry> {
        self.servers.get(server)?.get(uri)
    }

    /// How many updates each of `keys` has had.
    pub(super) fn counts(&self, keys: &[Key]) -> Vec<u64> {
        keys.iter()
            .map(|key| self.entry(key).map_or(0, |entry| entry.updates))
            .collect()
    }

    /// Word that `key` changed.
    fn updated(&mut self, (server, uri): &Key) {
        if let Some(entry) = self.servers.get_mut(server).and_then(|on| on.get_mut(uri)) {
            entry.ring();
        }
    }

    /// Word that each of `uris`, held on `server`, may have changed.
    fn each_updated(&mut self, server: &str, uris: &HashSet<String>) {
        if let Some(on) = self.servers.get_mut(server) {
            for uri in uris {
                if let Some(entry) = on.get_mut(uri) {
                    entry.ring();
                }
            }
        }
    }

    /// Word that each URI held on `server` may have changed.
    fn all_updated(&mut self, server: &str) {
        if let Some(on) = self.servers.get_mut(server) {
            for entry in on.values_mut() {
                entry.ring();
            }
        }
    }

    /// The URIs held on `server`, in normal form.
    fn held_on(&self, server: &str) -> HashSet<String> {
        self.servers
            .get(server)
            .map(|on| on.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// What moves as the URIs held on `server` change.
    fn wanted(&mut self, server: &str) -> watch::Receiver<u64> {
        self.wanted
            .entry(server.to_string())
            .or_insert_with(|| watch::channel(0).0)
            .subscribe()
    }
}

/// Wake `server`'s subscriber, if it has one: what is held there changed.
fn wake(wanted: &HashMap<String, watch::Sender<u64>>, server: &str) {
    if let Some(wanted) = wanted.get(server) {
        wanted.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// What a listen stream holds, let go of as it closes.
pub(super) struct Holding {
    me: Weak<Inner>,
    serial: u64,
    keys: Arc<[Key]>,
}

impl Holding {
    /// The URIs it holds, in the order the stream was granted them.
    pub(super) fn keys(&self) -> &Arc<[Key]> {
        &self.keys
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        if let Some(inner) = self.me.upgrade() {
            lock(&inner.subscriptions).release(self.serial, &self.keys);
        }
    }
}

/// Whether `serial` is upstream `id`'s connection in `g`: word on one since
/// replaced is of what the gateway no longer holds there.
pub(super) fn current(g: &Governance, id: &str, serial: u64) -> bool {
    g.upstreams
        .iter()
        .any(|slot| slot.id == id && slot.conn.as_ref().is_some_and(|up| up.serial == serial))
}

impl Gateway {
    /// Stream `serial` holds `keys`, its `bell` rung as any changes: what it
    /// holds, and how many updates each has had so far, which it starts from.
    pub(super) fn hold(
        &self,
        serial: u64,
        keys: Vec<Key>,
        bell: &Arc<watch::Sender<u64>>,
    ) -> (Holding, Vec<u64>) {
        let keys: Arc<[Key]> = keys.into();
        let counts = if keys.is_empty() {
            Vec::new()
        } else {
            lock(&self.inner.subscriptions).hold(serial, &keys, bell)
        };
        let holding = Holding {
            me: Arc::downgrade(&self.inner),
            serial,
            keys,
        };
        (holding, counts)
    }

    /// Word from upstream `id`, on its connection `serial`, that `raw`
    /// changed: each stream that holds it there is rung. Word on a
    /// connection since replaced is not passed on.
    pub(super) fn heard_resource_updated(&self, id: &str, serial: u64, raw: &str) {
        if !current(&self.inner.governance.load(), id, serial) {
            return;
        }
        let Ok(uri) = uri::normalize(raw) else {
            return;
        };
        let key = (id.to_string(), uri.as_str().to_string());
        lock(&self.inner.subscriptions).updated(&key);
    }

    /// Word from upstream `id`, on its connection `serial`, may have gone
    /// unread: each URI held there may have changed.
    pub(super) fn heard_resources_missed(&self, id: &str, serial: u64) {
        if current(&self.inner.governance.load(), id, serial) {
            lock(&self.inner.subscriptions).all_updated(id);
        }
    }

    /// Keep the URIs listen streams hold on upstream `id` subscribed on its
    /// connection `up`, while that connection is the upstream's: each newly
    /// held URI is subscribed, and each no longer held unsubscribed. Only a
    /// connection that [`tells`] of a resource changing once asked: a
    /// 2025-11-25 one by [`Subscriber`], a 2026-07-28 one by [`Listener`].
    ///
    /// The connection starts with none subscribed, so each URI held as it is
    /// put in place is subscribed, and its holders told it may have changed:
    /// it was held on the connection this one replaces, and what the server
    /// said while neither held it went unheard. A URI first held on this
    /// connection has missed nothing, unless a round leaves it unsubscribed
    /// ([`Subscriber::round`]).
    pub(super) fn keep_subscribed(&self, id: &str, up: &Upstream) {
        if !tells(up) {
            return;
        }
        let (owed, wanted) = {
            let mut subscriptions = lock(&self.inner.subscriptions);
            (subscriptions.held_on(id), subscriptions.wanted(id))
        };
        let me = Arc::downgrade(&self.inner);
        let notices = up.handle.subscribe();
        let shutdown = self.inner.shutdown.subscribe();
        match up.era {
            WireModel::Legacy => {
                let keeper = Subscriber {
                    me,
                    id: id.to_string(),
                    serial: up.serial,
                    owed,
                    notices,
                    wanted,
                    shutdown,
                };
                tokio::spawn(keeper.run());
            }
            WireModel::Modern => {
                let keeper = Listener {
                    me,
                    id: id.to_string(),
                    serial: up.serial,
                    owed,
                    notices,
                    wanted,
                    shutdown,
                };
                tokio::spawn(keeper.run());
            }
        }
    }
}

/// Keeps one connection's subscriptions in step with what streams hold on
/// its upstream.
///
/// It holds the gateway only by a weak reference, and the connection only
/// while it waits for an answer. It ends with the connection, when its
/// upstream is on another, or with the gateway.
struct Subscriber {
    me: Weak<Inner>,
    id: String,
    serial: u64,
    /// The URIs whose holders are owed word that they may have changed, each
    /// once it is subscribed: what the server said of it before then went
    /// unheard. Those held as the connection was put in place, and each that
    /// a round left unsubscribed.
    owed: HashSet<String>,
    /// The connection's notices: they close when its last handle goes.
    notices: broadcast::Receiver<Message>,
    /// Moves as the URIs held on its upstream change.
    wanted: watch::Receiver<u64>,
    shutdown: watch::Receiver<()>,
}

/// Why a subscribe or an unsubscribe did not take.
enum Failed {
    /// The server answered with an error, of that URI alone.
    Refused(String),
    /// No answer came, in time or at all: one asked after it would wait as
    /// long.
    Unanswered(String),
}

impl Failed {
    fn why(&self) -> &str {
        match self {
            Failed::Refused(why) | Failed::Unanswered(why) => why,
        }
    }
}

impl Subscriber {
    async fn run(mut self) {
        let mut subscribed = HashSet::new();
        let mut wait = RESUBSCRIBE_WAIT_FIRST;
        loop {
            self.wanted.borrow_and_update();
            let wanted = {
                let Some(gw) = Gateway::upgrade(&self.me) else {
                    return;
                };
                if !current(&gw.inner.governance.load(), &self.id, self.serial) {
                    return;
                }
                let held = lock(&gw.inner.subscriptions).held_on(&self.id);
                held
            };
            self.owed.retain(|uri| wanted.contains(uri));
            let Some(failed) = self.round(&wanted, &mut subscribed, wait).await else {
                return;
            };
            if failed {
                self.owed.extend(wanted.difference(&subscribed).cloned());
            }
            let caught_up: HashSet<String> = self.owed.intersection(&subscribed).cloned().collect();
            if !caught_up.is_empty() {
                self.owed.retain(|uri| !caught_up.contains(uri));
                if let Some(gw) = Gateway::upgrade(&self.me) {
                    lock(&gw.inner.subscriptions).each_updated(&self.id, &caught_up);
                }
            }
            let retry = failed.then_some(wait);
            wait = if failed {
                (wait * 2).min(RESUBSCRIBE_WAIT_MOST)
            } else {
                RESUBSCRIBE_WAIT_FIRST
            };
            tokio::select! {
                changed = self.wanted.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = after(retry) => {}
                () = closed(&mut self.notices) => return,
                _ = self.shutdown.changed() => return,
            }
        }
    }

    /// One round bringing what is subscribed on the connection, `subscribed`,
    /// to `wanted`: each URI no longer held is unsubscribed, then each newly
    /// held one subscribed. Whether one failed, so that the round is to be
    /// tried again after `wait`; `None` once the connection is not its
    /// upstream's, or the gateway is gone.
    ///
    /// The first the server does not answer ends the round, and those not yet
    /// asked wait for the next, rather than each waiting out its own timeout.
    /// They are asked in no set order, so one the server never answers holds
    /// back only those after it in a round, which differ from one to the next.
    /// An unsubscribe is asked once, and not again if it fails, so one left
    /// unanswered cannot hold the subscribes back for good.
    async fn round(
        &self,
        wanted: &HashSet<String>,
        subscribed: &mut HashSet<String>,
        wait: Duration,
    ) -> Option<bool> {
        for uri in subscribed.difference(wanted).cloned().collect::<Vec<_>>() {
            subscribed.remove(&uri);
            if let Err(failed) = self.ask(method::RESOURCES_UNSUBSCRIBE, &uri).await? {
                eprintln!(
                    "mcpdef: upstream '{}': resources/unsubscribe for '{}' failed ({})",
                    self.id,
                    clip(&uri, URI_KEPT),
                    failed.why()
                );
                if let Failed::Unanswered(_) = failed {
                    return Some(true);
                }
            }
        }
        let mut failed_any = false;
        for uri in wanted.difference(subscribed).cloned().collect::<Vec<_>>() {
            match self.ask(method::RESOURCES_SUBSCRIBE, &uri).await? {
                Ok(()) => {
                    subscribed.insert(uri);
                }
                Err(failed) => {
                    failed_any = true;
                    eprintln!(
                        "mcpdef: upstream '{}': resources/subscribe for '{}' failed ({}); \
                         asking again in {}s",
                        self.id,
                        clip(&uri, URI_KEPT),
                        failed.why(),
                        wait.as_secs()
                    );
                    if let Failed::Unanswered(_) = failed {
                        break;
                    }
                }
            }
        }
        Some(failed_any)
    }

    /// Send `method` naming `uri` on the connection, while it is its
    /// upstream's, and wait for the answer: `None` once it is not, or the
    /// gateway is gone.
    async fn ask(&self, method: &str, uri: &str) -> Option<Result<(), Failed>> {
        let (up, timeout, client) = {
            let gw = Gateway::upgrade(&self.me)?;
            let g = gw.inner.governance.load();
            let slot = g.upstreams.iter().find(|slot| slot.id == self.id)?;
            let up = slot.conn.as_ref().filter(|up| up.serial == self.serial)?;
            let timeout = g
                .upstream_timeout
                .map_or(SUBSCRIBE_TIMEOUT, |t| t.min(SUBSCRIBE_TIMEOUT));
            (Arc::clone(up), timeout, Arc::clone(&gw.inner.client_info))
        };
        let mut request = Message::request(Id::Num(0), method, Some(json!({ "uri": uri })));
        up.stamp(&mut request, &client);
        let answer = up.handle.call(request, Some(timeout)).await;
        Some(match answer {
            Ok(reply) => match reply.error {
                None => Ok(()),
                Some(error) => Err(Failed::Refused(refusal(&error))),
            },
            Err(e) => Err(Failed::Unanswered(e.to_string())),
        })
    }
}

/// Keeps a 2026-07-28 connection hearing of each URI held on its upstream: a
/// `subscriptions/listen` of MCPdef's own, naming them all.
///
/// When the URIs held change, a listen naming the new set is opened, and the
/// one before it is let go of only once the new one is acknowledged, so that
/// a URI both name is not unheard meanwhile. A listen that ends is opened
/// again, as W6's are, and a URI one leaves out is asked for again after a
/// wait. Each URI held but unheard for a while is told of, as possibly
/// changed, once a listen honours it ([`Subscriber::owed`]'s rule).
///
/// It holds the gateway only by a weak reference, and the connection only
/// while it opens a listen. It ends with the connection, when its upstream is
/// on another, or with the gateway.
struct Listener {
    me: Weak<Inner>,
    id: String,
    serial: u64,
    /// The URIs whose holders are owed word that they may have changed, each
    /// once a listen honours it: those held as the connection was put in
    /// place, those of a listen that ended, and those one left out.
    owed: HashSet<String>,
    /// The connection's notices: they close when its last handle goes.
    notices: broadcast::Receiver<Message>,
    /// Moves as the URIs held on its upstream change.
    wanted: watch::Receiver<u64>,
    shutdown: watch::Receiver<()>,
}

/// A listen open on the connection, and what it asked for.
struct Open {
    listen: Listen,
    /// The URIs it named.
    set: HashSet<String>,
    /// Those its acknowledgement honoured.
    honoured: HashSet<String>,
    /// When it was acknowledged.
    since: Instant,
}

/// How asking for a listen went.
enum Asked {
    /// It was acknowledged.
    Acknowledged(Open),
    /// It ended before it was: how.
    Ended(ListenEnd),
    /// The connection is not its upstream's, or the gateway is gone or
    /// stopping.
    Gone,
}

impl Listener {
    async fn run(mut self) {
        let mut open: Option<Open> = None;
        // The URIs the last listen asked for named, whether it was
        // acknowledged or not, and when to ask for them again, if a listen
        // ended or failed or left some out: a change to what is held asks at
        // once.
        let mut asked: Option<HashSet<String>> = None;
        let mut again: Option<Instant> = None;
        let mut wait = RESUBSCRIBE_WAIT_FIRST;
        loop {
            self.wanted.borrow_and_update();
            let wanted = {
                let Some(gw) = Gateway::upgrade(&self.me) else {
                    return;
                };
                if !current(&gw.inner.governance.load(), &self.id, self.serial) {
                    return;
                }
                let held = lock(&gw.inner.subscriptions).held_on(&self.id);
                held
            };
            self.owed.retain(|uri| wanted.contains(uri));
            if wanted.is_empty() {
                open = None;
                asked = None;
                again = None;
                wait = RESUBSCRIBE_WAIT_FIRST;
            } else if asked.as_ref() != Some(&wanted)
                || again.is_some_and(|at| at <= Instant::now())
            {
                again = None;
                asked = Some(wanted.clone());
                match self.ask(&wanted, &mut open).await {
                    Asked::Acknowledged(next) => {
                        let caught_up: HashSet<String> =
                            self.owed.intersection(&next.honoured).cloned().collect();
                        if !caught_up.is_empty() {
                            self.owed.retain(|uri| !caught_up.contains(uri));
                            self.ring(&caught_up);
                        }
                        let mut left: Vec<&String> = wanted.difference(&next.honoured).collect();
                        if left.is_empty() {
                            wait = RESUBSCRIBE_WAIT_FIRST;
                        } else {
                            left.sort();
                            eprintln!(
                                "mcpdef: upstream '{}': its resource listen left out '{}'{}; \
                                 asking again in {}s",
                                self.id,
                                clip(left[0], URI_KEPT),
                                match left.len() {
                                    1 => String::new(),
                                    n => format!(" and {} more", n - 1),
                                },
                                wait.as_secs()
                            );
                            self.owed.extend(left.into_iter().cloned());
                            again = Some(Instant::now() + wait);
                            wait = (wait * 2).min(RESUBSCRIBE_WAIT_MOST);
                        }
                        open = Some(next);
                    }
                    Asked::Ended(end) => {
                        let Some(why) = self.ended_because(end) else {
                            return;
                        };
                        // The one before it, if any, still hears what it
                        // honoured: the rest goes unheard until one does.
                        let heard = open.as_ref().map(|open| &open.honoured);
                        self.owed.extend(
                            wanted
                                .iter()
                                .filter(|uri| heard.is_none_or(|heard| !heard.contains(*uri)))
                                .cloned(),
                        );
                        eprintln!(
                            "mcpdef: upstream '{}': its resource listen {why}; opening it again \
                             in {}s",
                            self.id,
                            wait.as_secs()
                        );
                        again = Some(Instant::now() + wait);
                        wait = (wait * 2).min(RESUBSCRIBE_WAIT_MOST);
                    }
                    Asked::Gone => return,
                }
            }
            tokio::select! {
                changed = self.wanted.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                end = ended(&mut open) => {
                    let Some(gone) = open.take() else {
                        continue;
                    };
                    let Some(why) = self.ended_because(end) else {
                        return;
                    };
                    self.owed.extend(gone.set);
                    if gone.since.elapsed() >= LISTEN_LASTED {
                        again = Some(Instant::now());
                        wait = RESUBSCRIBE_WAIT_FIRST;
                    } else {
                        eprintln!(
                            "mcpdef: upstream '{}': its resource listen {why}; opening it again \
                             in {}s",
                            self.id,
                            wait.as_secs()
                        );
                        again = Some(Instant::now() + wait);
                        wait = (wait * 2).min(RESUBSCRIBE_WAIT_MOST);
                    }
                }
                () = until(again) => {}
                () = closed(&mut self.notices) => return,
                _ = self.shutdown.changed() => return,
            }
        }
    }

    /// Open a listen on the connection naming `wanted`, and wait for its
    /// acknowledgement. `old`, the one open before it, stays open until then,
    /// so that a URI both name is not unheard meanwhile, and is let go of
    /// once the new one is acknowledged. If `old` ends first, what it named is
    /// owed.
    async fn ask(&mut self, wanted: &HashSet<String>, old: &mut Option<Open>) -> Asked {
        let Some(mut next) = self.open(wanted) else {
            return Asked::Gone;
        };
        loop {
            tokio::select! {
                acked = next.acknowledged() => {
                    let Some(acked) = acked else {
                        return Asked::Ended(next.ended().await);
                    };
                    let honoured = honoured(&acked, wanted);
                    *old = None;
                    return Asked::Acknowledged(Open {
                        listen: next,
                        set: wanted.clone(),
                        honoured,
                        since: Instant::now(),
                    });
                }
                end = ended(old) => {
                    if end == ListenEnd::Down {
                        return Asked::Gone;
                    }
                    if let Some(gone) = old.take() {
                        self.owed.extend(gone.set);
                    }
                }
                () = closed(&mut self.notices) => return Asked::Gone,
                _ = self.shutdown.changed() => return Asked::Gone,
            }
        }
    }

    /// A listen on the connection naming `wanted`, stamped for its revision,
    /// while the connection is its upstream's.
    fn open(&self, wanted: &HashSet<String>) -> Option<Listen> {
        let gw = Gateway::upgrade(&self.me)?;
        let g = gw.inner.governance.load();
        let slot = g.upstreams.iter().find(|slot| slot.id == self.id)?;
        let up = slot.conn.as_ref().filter(|up| up.serial == self.serial)?;
        let mut uris: Vec<&String> = wanted.iter().collect();
        uris.sort();
        let mut request = Message::request(
            Id::Num(0),
            method::SUBSCRIPTIONS_LISTEN,
            Some(json!({ "notifications": { "resourceSubscriptions": uris } })),
        );
        up.stamp(&mut request, &gw.inner.client_info);
        Some(up.handle.listen(request))
    }

    /// Why a listen ended, as its log line says it: `None` if it is not to be
    /// asked for again on this connection, which is said once here.
    fn ended_because(&self, end: ListenEnd) -> Option<String> {
        match end {
            ListenEnd::Completed => Some("ended".into()),
            ListenEnd::Failed(why) => Some(why),
            ListenEnd::NotServed(said) => {
                eprintln!(
                    "mcpdef: upstream '{}' says it tells of a resource changing, but it does not \
                     serve subscriptions/listen ({said}): resources held there are not heard of",
                    self.id
                );
                None
            }
            ListenEnd::Down => None,
        }
    }

    /// Word that each of `uris` may have changed, to each stream that holds
    /// it.
    fn ring(&self, uris: &HashSet<String>) {
        if let Some(gw) = Gateway::upgrade(&self.me) {
            lock(&gw.inner.subscriptions).each_updated(&self.id, uris);
        }
    }
}

/// What `acked` says a listen honours of `wanted`: the URIs its
/// `resourceSubscriptions` names, in normal form. One whose words went unread
/// is taken to honour them all, as W6 takes an acknowledgement it missed to
/// have come.
fn honoured(acked: &Acknowledged, wanted: &HashSet<String>) -> HashSet<String> {
    let Acknowledged::Said(word) = acked else {
        return wanted.clone();
    };
    word.params
        .as_ref()
        .and_then(|params| params.get("notifications"))
        .and_then(|asked| asked.get("resourceSubscriptions"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|raw| uri::normalize(raw).ok())
        .map(|uri| uri.as_str().to_string())
        .filter(|uri| wanted.contains(uri))
        .collect()
}

/// How the listen open, if there is one, ends; never, if there is none.
async fn ended(open: &mut Option<Open>) -> ListenEnd {
    match open {
        Some(open) => open.listen.ended().await,
        None => std::future::pending().await,
    }
}

/// Done at `at`, if there is a time; never, if not.
async fn until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// An error an upstream answered with, as one line: its code and message.
fn refusal(error: &Value) -> String {
    let code = error.get("code").and_then(Value::as_i64);
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("no reason given");
    let cut: String = message.chars().take(200).collect();
    format!(
        "{}: {cut:?}",
        code.map_or_else(|| "no code".into(), |code| code.to_string())
    )
}

/// Done after `wait`, if there is one; never, if not.
async fn after(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending().await,
    }
}

/// Done once `notices` closes: its connection's last handle went. What comes
/// on it is read and let go.
async fn closed(notices: &mut broadcast::Receiver<Message>) {
    loop {
        match notices.recv().await {
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => return,
        }
    }
}
