// SPDX-License-Identifier: Apache-2.0
//! Per-caller upstreams. A server set to `isolation = "per-caller"` has an
//! instance of its own for each caller, opened by the first request of that
//! caller's that needs one: for a stdio server, a process of its own; for an
//! HTTP server, a session of its own on it. Each of its requests goes there,
//! and no other caller's does, so what one caller leaves in the server, its
//! pages, its sign-ins, its files, no other sees.
//!
//! Who a caller is: the subject of the token it came with, at the issuer that
//! minted it, a client key's name at the gateway among them; else the
//! identity of its client certificate. A request no credential names is
//! refused such a server: there is no one to keep it apart from.
//!
//! An HTTP server keeps its callers apart only as far as it keeps each
//! session's state apart: an instance it gives no session is refused, since
//! it would hold nothing of its own.
//!
//! A server keeps at most `max_instances` open at once: a request that would
//! open one more is refused. An instance that has served no request for
//! `idle_ms` is stopped. An HTTP instance's session is ended once the last
//! request it carried is done and it is no longer its caller's.
//!
//! The connection the gateway keeps to the server, as it keeps one to a shared
//! server, still lists its tools: they are pinned, scanned and routed from it.
//! It is sent no caller's request. An instance that goes down is forgotten,
//! and its caller's next request opens another.
//!
//! The instances follow the settings that connection opened on: a reload
//! whose new settings do not open leaves the old ones serving, instances
//! and all, as it leaves a shared server's connection, until the server's
//! keeper opens the new ones.

use super::caller::{CallerKey, Who};
use super::mirror::Mirroring;
use super::supervise::{reach, secs, Connect, Tenure};
use super::{lock, Gateway, Listed, Slot, Upstream, UpstreamOptions, CONNECTIONS};
use crate::redact::redact_urls;
use mcpdef_audit::{Attrs, Entry, Kind};
use mcpdef_core::Decision;
use mcpdef_transport::{HandleOptions, Transport, UpstreamHandle};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{watch, Notify, OnceCell};
use tokio::time::Instant;

/// The rule a request to a per-caller server is refused under when no
/// credential names its caller.
pub(crate) const NO_CALLER: &str = "no-caller";

/// The rule a request is refused under when its caller has no instance, and
/// its server keeps as many as its `max_instances` lets it.
pub(crate) const MAX_INSTANCES: &str = "max-instances";

/// The rule a request is refused under when the HTTP server it would open
/// its caller's instance of gives that instance no session: the server keeps
/// nothing apart for it, as a 2026-07-28 server, which gives none, does not.
pub(crate) const NO_SESSION: &str = "no-session";

/// The most instances a per-caller server keeps open at once, unless its
/// `max_instances` says otherwise.
pub const DEFAULT_MAX_INSTANCES: usize = 16;

/// How long an instance may serve no request before it is stopped, unless
/// its server's `idle_ms` says otherwise: ten minutes.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(600);

/// How long ending an instance's session may take.
const END_WITHIN: Duration = Duration::from_secs(5);

/// Whether a server's callers share one upstream (`[[server]] isolation`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Isolation {
    /// Every caller's requests go to the one connection the gateway keeps.
    #[default]
    Shared,
    /// Each caller has an instance of its own.
    PerCaller,
}

impl Isolation {
    /// As the config spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Isolation::Shared => "shared",
            Isolation::PerCaller => "per-caller",
        }
    }
}

/// How many instances a per-caller server keeps, and for how long
/// (`max_instances`, `idle_ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceLimits {
    /// The most it keeps open at once.
    pub max: usize,
    /// How long one may serve no request before it is stopped; `None`,
    /// never.
    pub idle: Option<Duration>,
}

impl Default for InstanceLimits {
    fn default() -> Self {
        InstanceLimits {
            max: DEFAULT_MAX_INSTANCES,
            idle: Some(DEFAULT_IDLE),
        }
    }
}

/// A per-caller server's instances, as its status shows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct InstanceCount {
    /// How many it keeps now, open or opening: what `max` is counted
    /// against.
    pub open: usize,
    /// `max_instances`.
    pub max: usize,
    /// `idle_ms`; absent when an instance is never stopped for being idle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_ms: Option<u64>,
}

/// A per-caller server's instances, by caller, and how a new one opens.
pub(super) struct Instances {
    connect: Connect,
    options: UpstreamOptions,
    by_caller: Mutex<HashMap<CallerKey, Arc<Instance>>>,
}

/// One caller's instance: opened once, by the first request that needs it.
struct Instance {
    opened: OnceCell<Arc<Upstream>>,
    /// Dropped with the instance, once it is forgotten, or its server's
    /// instances are, and the requests it carries are done: what ends its
    /// watch, since a connection whose handle is dropped never goes down.
    gone: watch::Sender<()>,
    /// The requests it serves, and since when it has served none.
    activity: Arc<Activity>,
}

impl Default for Instance {
    fn default() -> Self {
        Instance {
            opened: OnceCell::new(),
            gone: watch::channel(()).0,
            activity: Arc::new(Activity {
                serving: AtomicUsize::new(0),
                since: Mutex::new(Instant::now()),
                freed: Notify::new(),
            }),
        }
    }
}

/// How many requests an instance is serving, each counted from when it was
/// given the instance, and since when it has served none: whether it is idle.
struct Activity {
    serving: AtomicUsize,
    /// When its last request ended, or it was made.
    since: Mutex<Instant>,
    /// Told when its last request ends.
    freed: Notify,
}

impl Activity {
    /// Since when it has served no request, if it serves none now.
    fn idle_since(&self) -> Option<Instant> {
        (self.serving.load(Ordering::SeqCst) == 0).then(|| *lock(&self.since))
    }
}

/// A request an instance serves: while it is held, the instance is not idle.
pub(super) struct Busy(Arc<Activity>);

impl Busy {
    fn of(activity: &Arc<Activity>) -> Self {
        activity.serving.fetch_add(1, Ordering::SeqCst);
        Busy(Arc::clone(activity))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        *lock(&self.0.since) = Instant::now();
        if self.0.serving.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.freed.notify_one();
        }
    }
}

/// What ends an instance's session on its server as its connection is
/// dropped: once the last request it carried is done, and it is no longer
/// its caller's. Over a pipe there is none to end, and the handle, dropped,
/// closes the process.
pub(super) struct Ending {
    id: String,
    handle: Option<UpstreamHandle>,
}

impl Ending {
    fn of(id: &str, handle: &UpstreamHandle) -> Self {
        Ending {
            id: id.to_string(),
            handle: Some(handle.clone()),
        }
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        // One that went down has no session left to end.
        if handle.down_reason().is_some() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            eprintln!(
                "mcpdef: upstream '{}': an instance's session was not ended: it was let go \
                 of outside the runtime that would end it",
                self.id
            );
            return;
        };
        let id = std::mem::take(&mut self.id);
        runtime.spawn(async move {
            match tokio::time::timeout(END_WITHIN, handle.end_session()).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => eprintln!(
                    "mcpdef: upstream '{id}': ending an instance's session: {}",
                    redact_urls(&e.to_string())
                ),
                Err(_) => eprintln!(
                    "mcpdef: upstream '{id}': ending an instance's session took longer than {}",
                    secs(END_WITHIN)
                ),
            }
        });
    }
}

/// What befell an instance, as its own records say.
#[derive(Clone, Copy)]
enum Event {
    /// It opened.
    Up,
    /// It went down.
    Down,
    /// It was stopped, having served no request for `idle_ms`.
    Idle,
}

/// What an instance's watch needs: its server, its instances, its caller as
/// they are kept and as they are recorded, what says it is gone, and what
/// says it is idle.
struct Watched {
    id: String,
    instances: Weak<Instances>,
    caller: CallerKey,
    agent: String,
    gone: watch::Receiver<()>,
    activity: Arc<Activity>,
    idle: Option<Duration>,
}

/// The connection a request goes to: for a shared server, the one its place
/// holds, borrowed from it.
pub(super) struct Serving<'a> {
    pub(super) up: Cow<'a, Arc<Upstream>>,
    /// For a per-caller server, which instance: what its records name.
    pub(super) instance: Option<String>,
    /// For a per-caller server, the request its instance serves.
    _busy: Option<Busy>,
}

impl Instances {
    pub(super) fn new(connect: Connect, options: UpstreamOptions) -> Self {
        Instances {
            connect,
            options,
            by_caller: Mutex::default(),
        }
    }

    /// Forget every caller's instance: each caller's next request opens
    /// another. One serves the requests it already carries, and then stops.
    pub(super) fn forget_all(&self) {
        lock(&self.by_caller).clear();
    }

    /// Whether these instances open as `connect` does.
    fn open_as(&self, connect: &Connect) -> bool {
        Arc::ptr_eq(&self.connect, connect)
    }

    /// `caller`'s instance, opened or not, and the request it is given to
    /// serve. One is made for a caller that has none, unless the server
    /// keeps as many as `max_instances` lets it already: how many, then.
    fn of(&self, caller: &CallerKey) -> Result<(Arc<Instance>, Busy), usize> {
        let mut by_caller = lock(&self.by_caller);
        let kept = by_caller.len();
        let instance = match by_caller.get(caller) {
            Some(instance) => Arc::clone(instance),
            None if kept >= self.options.instances.max => return Err(kept),
            None => Arc::clone(by_caller.entry(caller.clone()).or_default()),
        };
        let busy = Busy::of(&instance.activity);
        Ok((instance, busy))
    }

    /// Forget `caller`'s instance, `instance`, if it did not open and no
    /// request waits on it, so that it holds no place among those
    /// `max_instances` counts. Each request that failed to open it lets go of
    /// it first: the last of them forgets it.
    fn unopened(&self, caller: &CallerKey, instance: &Arc<Instance>) {
        let mut by_caller = lock(&self.by_caller);
        let forget = by_caller.get(caller).is_some_and(|kept| {
            Arc::ptr_eq(kept, instance)
                && kept.opened.get().is_none()
                && kept.activity.serving.load(Ordering::SeqCst) == 0
        });
        if forget {
            by_caller.remove(caller);
        }
    }

    /// Forget `caller`'s instance, if it is still the connection `serial`:
    /// the next request opens another.
    fn forget(&self, caller: &CallerKey, serial: u64) {
        let mut by_caller = lock(&self.by_caller);
        let current = by_caller
            .get(caller)
            .and_then(|instance| instance.opened.get())
            .is_some_and(|up| up.serial == serial);
        if current {
            by_caller.remove(caller);
        }
    }

    /// Forget `caller`'s instance, the connection `serial`, if it serves no
    /// request and has served none for `idle`: whether it was. `None` when
    /// it is no longer the caller's.
    fn forget_idle(&self, caller: &CallerKey, serial: u64, idle: Duration) -> Option<bool> {
        let mut by_caller = lock(&self.by_caller);
        let instance = by_caller
            .get(caller)
            .filter(|instance| instance.opened.get().is_some_and(|up| up.serial == serial))?;
        let idle = instance
            .activity
            .idle_since()
            .is_some_and(|since| since.elapsed() >= idle);
        if idle {
            by_caller.remove(caller);
        }
        Some(idle)
    }

    /// How many instances the server keeps, and its limits.
    fn count(&self) -> InstanceCount {
        let limits = self.options.instances;
        InstanceCount {
            open: lock(&self.by_caller).len(),
            max: limits.max,
            idle_ms: limits
                .idle
                .map(|idle| u64::try_from(idle.as_millis()).unwrap_or(u64::MAX)),
        }
    }
}

impl Slot {
    /// Whether this place's callers are served as `connect` and `options`
    /// say: by the one connection, for a shared server; for a per-caller
    /// one, by instances `connect` opens.
    fn serves_callers_as(&self, connect: &Connect, options: UpstreamOptions) -> bool {
        match (&self.instances, options.isolation) {
            (None, Isolation::Shared) => true,
            (Some(instances), Isolation::PerCaller) => instances.open_as(connect),
            _ => false,
        }
    }

    /// Serve this place's callers as `connect` and `options` say, if they
    /// are not already: for a per-caller server, a new set of instances,
    /// none open yet, in place of any it had.
    pub(super) fn serve_callers_as(&mut self, connect: &Connect, options: UpstreamOptions) {
        if !self.serves_callers_as(connect, options) {
            self.instances = (options.isolation == Isolation::PerCaller)
                .then(|| Arc::new(Instances::new(Arc::clone(connect), options)));
        }
    }

    /// For a per-caller server, how many instances it keeps, and its limits.
    pub(super) fn instance_count(&self) -> Option<InstanceCount> {
        self.instances.as_ref().map(|instances| instances.count())
    }
}

impl Gateway {
    /// Serve the callers of upstream `id`'s place, held under `tenure`, as
    /// `connect` and `options` say: the settings its keeper's connection
    /// just opened on. A reload whose new settings did not open left its
    /// callers served on the old ones, which they are no longer once the new
    /// ones have.
    pub(super) fn settle_callers(
        &self,
        id: &str,
        tenure: &Arc<Tenure>,
        connect: &Connect,
        options: UpstreamOptions,
    ) {
        let held = |slot: &Slot| slot.id == id && Arc::ptr_eq(&slot.tenure, tenure);
        let unsettled = self
            .inner
            .governance
            .load()
            .upstreams
            .iter()
            .any(|slot| held(slot) && !slot.serves_callers_as(connect, options));
        if unsettled {
            self.govern(|g| {
                if let Some(slot) = g.upstreams.iter_mut().find(|slot| held(slot)) {
                    slot.serve_callers_as(connect, options);
                }
            });
        }
    }

    /// The connection a request of `who`'s to `slot` goes to: the one the
    /// gateway keeps, or for a per-caller server, `who`'s own instance,
    /// opened now if it has none. Why there is none, as the decision that
    /// refuses the request.
    pub(super) async fn serving<'a>(
        &self,
        slot: &'a Slot,
        who: &Who<'_>,
    ) -> Result<Serving<'a>, Decision> {
        let Some(instances) = &slot.instances else {
            return match &slot.conn {
                Some(up) => Ok(Serving {
                    up: Cow::Borrowed(up),
                    instance: None,
                    _busy: None,
                }),
                None => Err(slot.down(None)),
            };
        };
        let Some(caller) = who.caller_key() else {
            return Err(Decision::Deny {
                rule: NO_CALLER.into(),
                reason: format!(
                    "server '{}' keeps an upstream for each caller, and no token or client \
                     certificate names this one",
                    slot.id
                ),
            });
        };
        // An instance found down before its watch forgot it is forgotten
        // here, and one more opened in its place.
        for _ in 0..2 {
            let (instance, busy) = instances.of(&caller).map_err(|kept| Decision::Deny {
                rule: MAX_INSTANCES.into(),
                reason: format!(
                    "server '{}' keeps as many instances as its `max_instances` lets it \
                     ({kept}), and none for this caller",
                    slot.id
                ),
            })?;
            let opened = instance
                .opened
                .get_or_try_init(|| self.open_instance(slot, instances, &caller, who, &instance))
                .await;
            let up = match opened {
                Ok(up) => up,
                Err(refused) => {
                    drop(busy);
                    instances.unopened(&caller, &instance);
                    return Err(refused);
                }
            };
            if up.handle.down_reason().is_some() {
                instances.forget(&caller, up.serial);
                continue;
            }
            return Ok(Serving {
                up: Cow::Owned(Arc::clone(up)),
                instance: Some(up.serial.to_string()),
                _busy: Some(busy),
            });
        }
        Err(Decision::Deny {
            rule: "upstream-down".into(),
            reason: format!(
                "upstream '{}': each instance opened for this caller went down as it opened",
                slot.id
            ),
        })
    }

    /// Open `instance`, of `slot`'s server, for `caller`, whose request `who`
    /// is the first to need it. Its opening is recorded, its going down, and
    /// its being stopped for being idle.
    async fn open_instance(
        &self,
        slot: &Slot,
        instances: &Arc<Instances>,
        caller: &CallerKey,
        who: &Who<'_>,
        instance: &Instance,
    ) -> Result<Arc<Upstream>, Decision> {
        let id = slot.id.as_str();
        let options = instances.options;
        let client = self.introduction(id);
        let budget = self.opening_budget(options.spec);
        let (transport, listed) = reach(id, &instances.connect, options, &client, &budget)
            .await
            .map_err(|e| {
                let why = redact_urls(&format!("{e:#}")).into_owned();
                eprintln!(
                    "mcpdef: upstream '{id}' did not open an instance for {}: {why}",
                    who.agent
                );
                Decision::Deny {
                    rule: "upstream-down".into(),
                    reason: format!(
                        "upstream '{id}' did not open an instance for this caller ({why})"
                    ),
                }
            })?;
        // Over HTTP, an instance is kept apart in the session its server
        // gives it. One given none would hold nothing of its own.
        if transport.session_given() == Some(false) {
            eprintln!(
                "mcpdef: upstream '{id}' gave the instance it opened for {} no session, so \
                 keeps nothing apart for it; the request is refused",
                who.agent
            );
            return Err(Decision::Deny {
                rule: NO_SESSION.into(),
                reason: format!(
                    "server '{id}' keeps an upstream for each caller, and gave this caller's \
                     instance no session to keep it apart in"
                ),
            });
        }
        let up = self.adopt(id, transport, listed, options, who);
        self.audit_instance(id, &who.agent, up.serial, Event::Up)
            .await;
        let watched = Watched {
            id: id.to_string(),
            instances: Arc::downgrade(instances),
            caller: caller.clone(),
            agent: who.agent.clone(),
            gone: instance.gone.subscribe(),
            activity: Arc::clone(&instance.activity),
            idle: options.instances.idle,
        };
        self.watch_instance(watched, &up);
        Ok(up)
    }

    /// Hand an instance's transport to the handle that carries each of its
    /// caller's requests, `who` the first. Nothing else is judged of it: its
    /// server's tools are listed, pinned and scanned from the connection the
    /// gateway keeps. What it asks its client goes to its caller alone, and
    /// its session ends with it.
    fn adopt(
        &self,
        id: &str,
        transport: Box<dyn Transport>,
        listed: Listed,
        options: UpstreamOptions,
        who: &Who<'_>,
    ) -> Arc<Upstream> {
        let Listed {
            spec,
            tools,
            offers,
            told,
            ..
        } = listed;
        let (tls, auth) = (transport.tls(), transport.auth());
        let params = transport.param_headers();
        let mirroring = Mirroring::judge(id, &tools, params.as_ref(), None);
        let handle = UpstreamHandle::spawn_with(
            id,
            transport,
            HandleOptions {
                max_inflight: options.max_inflight,
                trip_after: options.trip_after,
            },
        );
        let serial = CONNECTIONS.fetch_add(1, Ordering::Relaxed);
        let who = who.served_by(Some(serial.to_string()));
        handle.ask_with(self.asks_of_instance(id, &who));
        let ends = Some(Ending::of(id, &handle));
        Arc::new(Upstream {
            handle,
            serial,
            era: spec.era(),
            spec_version: spec.version(),
            tools,
            tls,
            auth,
            mirroring: Arc::new(mirroring),
            params,
            offers,
            told,
            _ends: ends,
        })
    }

    /// Watch `up`, an instance. When it goes down: say so, record it, and
    /// forget it, so that its caller's next request opens another. When it
    /// has served no request for `idle`: stop it, so, and record that. The
    /// watch ends with the instance, and with the gateway.
    fn watch_instance(&self, watched: Watched, up: &Arc<Upstream>) {
        let Watched {
            id,
            instances,
            caller,
            agent,
            mut gone,
            activity,
            idle,
        } = watched;
        let watch = up.handle.watch();
        let serial = up.serial;
        let mut shutdown = self.inner.shutdown.subscribe();
        let me = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let down = watch.down();
            tokio::pin!(down);
            loop {
                // When it will have been idle long enough, if it is idle.
                // One so far off that no clock reaches it never is.
                let stops_at = idle
                    .zip(activity.idle_since())
                    .and_then(|(idle, since)| since.checked_add(idle));
                tokio::select! {
                    reason = &mut down => {
                        eprintln!(
                            "mcpdef: upstream '{id}', instance {serial} for {agent}, is down: {}",
                            redact_urls(&reason)
                        );
                        if let Some(instances) = instances.upgrade() {
                            instances.forget(&caller, serial);
                        }
                        if let Some(gw) = Gateway::upgrade(&me) {
                            gw.audit_instance(&id, &agent, serial, Event::Down).await;
                        }
                        return;
                    }
                    _ = gone.changed() => return,
                    _ = shutdown.changed() => return,
                    // Its last request ended: idle from then.
                    () = activity.freed.notified() => {}
                    () = until(stops_at) => {
                        let Some((instances, idle)) = instances.upgrade().zip(idle) else {
                            return;
                        };
                        match instances.forget_idle(&caller, serial, idle) {
                            // Given a request meanwhile.
                            Some(false) => {}
                            Some(true) => {
                                eprintln!(
                                    "mcpdef: upstream '{id}', instance {serial} for {agent}, is \
                                     stopped: it served no request for {}",
                                    secs(idle)
                                );
                                if let Some(gw) = Gateway::upgrade(&me) {
                                    gw.audit_instance(&id, &agent, serial, Event::Idle).await;
                                }
                                return;
                            }
                            // No longer its caller's: it stops with the
                            // requests it carries.
                            None => return,
                        }
                    }
                }
            }
        });
    }

    /// Record what befell instance `serial`, as a record of its own
    /// (`kind = "upstream"`), under the caller it is kept for: the event is
    /// the `method`, as for the connection the gateway keeps; one stopped for
    /// being idle is `stop`, under the rule `idle`.
    async fn audit_instance(&self, server: &str, agent: &str, serial: u64, event: Event) {
        let (method, decision, rule) = match event {
            Event::Up => ("up", Decision::Allow, None),
            Event::Down => (
                "down",
                Decision::Deny {
                    rule: "upstream-down".into(),
                    reason: String::new(),
                },
                None,
            ),
            Event::Idle => ("stop", Decision::Allow, Some("idle".to_string())),
        };
        let entry = Entry {
            agent: agent.to_string(),
            server: server.to_string(),
            method: Some(method.to_string()),
            tool: None,
            decision,
            latency_ms: 0,
            attrs: Attrs {
                kind: Kind::Upstream,
                rule,
                instance: Some(serial.to_string()),
                ..Attrs::default()
            },
        };
        if let Err(e) = self.inner.ledger.append(entry).await {
            eprintln!("mcpdef: audit append failed: {e}");
        }
    }
}

/// Wait until `at`; with none, for ever.
async fn until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::supervise::Offers;
    use crate::gateway::Caller;
    use mcpdef_auth::Principal;
    use mcpdef_core::{method, Message};
    use mcpdef_transport::duplex_pair;
    use serde_json::json;
    use std::time::{Duration, Instant};

    /// What stops each server [`answering`] opened, in the order opened.
    type Kills = Arc<Mutex<Vec<tokio::sync::oneshot::Sender<()>>>>;

    /// A server over an in-memory pipe that opens: it answers `initialize`,
    /// lists no tools, and refuses whatever else it is asked, until `kills`
    /// stops it.
    fn answering(kills: &Kills) -> Connect {
        let kills = Arc::clone(kills);
        Arc::new(move || {
            let (kill, killed) = tokio::sync::oneshot::channel::<()>();
            lock(&kills).push(kill);
            Box::pin(async move {
                let (ours, mut theirs) = duplex_pair();
                tokio::spawn(async move {
                    tokio::pin!(killed);
                    loop {
                        let msg = tokio::select! {
                            _ = &mut killed => return,
                            msg = theirs.recv() => match msg {
                                Ok(Some(msg)) => msg,
                                _ => return,
                            },
                        };
                        let Some(id) = msg.id.clone().filter(|_| msg.is_request()) else {
                            continue;
                        };
                        let reply = match msg.method() {
                            Some(method::INITIALIZE) => Message::result(
                                id,
                                json!({
                                    "protocolVersion": "2025-11-25",
                                    "capabilities": { "tools": {} },
                                    "serverInfo": { "name": "answering", "version": "0" }
                                }),
                            ),
                            Some(method::TOOLS_LIST) => Message::result(id, json!({ "tools": [] })),
                            _ => Message::error(id, -32601, "not served"),
                        };
                        if theirs.send(reply).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(Box::new(ours) as Box<dyn Transport>)
            })
        })
    }

    /// A gateway, and a place in it for a per-caller server [`answering`]
    /// opens, each stopped by `kills`.
    fn per_caller(dir: &tempfile::TempDir, kills: &Kills) -> (Gateway, Slot, UpstreamOptions) {
        let ledger = mcpdef_audit::Ledger::open(dir.path().join("audit.log")).unwrap();
        let gw = Gateway::new(mcpdef_policy::Policy::new(), ledger, "agent:test");
        let options = UpstreamOptions {
            isolation: Isolation::PerCaller,
            ..UpstreamOptions::default()
        };
        let mut slot = Slot::new("a".into(), Arc::default(), Tenure::new(), true, false);
        slot.serve_callers_as(&answering(kills), options);
        (gw, slot, options)
    }

    fn alice() -> Caller {
        caller("alice")
    }

    /// A caller its token names `subject`.
    fn caller(subject: &str) -> Caller {
        Caller {
            principal: Some(Principal {
                subject: subject.into(),
                scopes: vec![],
                roles: vec![],
                client_id: None,
                issuer: "https://idp.test".into(),
            }),
            ..Caller::default()
        }
    }

    /// Wait until `until` holds, for as long as a test may.
    async fn eventually(what: &str, until: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !until() {
            assert!(Instant::now() < deadline, "never: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// An instance found down before its watch forgot it, as one is between
    /// going down and its watch hearing so, is forgotten by the request that
    /// finds it, and another is opened in its place.
    #[tokio::test]
    async fn an_instance_found_down_is_forgotten_and_another_opened() {
        let dir = tempfile::tempdir().unwrap();
        let (gw, slot, options) = per_caller(&dir, &Kills::default());
        let caller = alice();
        let who = Who::of(&caller, || unreachable!());
        let key = who.caller_key().unwrap();
        let instances = slot.instances.clone().unwrap();

        // Down, with no watch on it.
        let (ours, theirs) = duplex_pair();
        let listed = Listed {
            spec: Default::default(),
            tools: Vec::new(),
            changed: false,
            offers: Offers::default(),
            told: None,
        };
        let down = gw.adopt("a", Box::new(ours), listed, options, &who);
        drop(theirs);
        eventually("it is down", || down.handle.down_reason().is_some()).await;
        let (kept, _) = instances.of(&key).ok().unwrap();
        assert!(kept.opened.set(Arc::clone(&down)).is_ok());
        drop(kept);

        let serving = gw
            .serving(&slot, &who)
            .await
            .unwrap_or_else(|refused| panic!("{refused:?}"));
        assert_ne!(serving.up.serial, down.serial, "another instance");
        assert!(serving.up.handle.down_reason().is_none());
        assert_eq!(serving.instance, Some(serving.up.serial.to_string()));
        let (kept, _) = instances.of(&key).ok().unwrap();
        let kept = kept.opened.get().map(|up| up.serial);
        assert_eq!(kept, Some(serving.up.serial), "the caller's now");
    }

    /// An instance's watch ends with it: once it is forgotten and the
    /// requests it carried are done, no task of its is left.
    #[tokio::test]
    async fn the_watch_on_an_instance_ends_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let (gw, slot, _) = per_caller(&dir, &Kills::default());
        let caller = alice();
        let who = Who::of(&caller, || unreachable!());
        let alive = || {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        };
        let before = alive();

        let serving = gw
            .serving(&slot, &who)
            .await
            .unwrap_or_else(|refused| panic!("{refused:?}"));
        assert!(alive() > before, "it runs tasks of its own");
        slot.instances.as_ref().unwrap().forget_all();
        drop(serving);
        eventually("its tasks end", || alive() == before).await;
    }

    /// An instance that goes down is forgotten as its watch hears so, not
    /// only once its caller's next request finds it down: what it held is
    /// let go of then.
    #[tokio::test]
    async fn an_instance_that_goes_down_is_forgotten_as_it_does() {
        let dir = tempfile::tempdir().unwrap();
        let kills = Kills::default();
        let (gw, slot, _) = per_caller(&dir, &kills);
        let caller = alice();
        let who = Who::of(&caller, || unreachable!());
        let instances = slot.instances.clone().unwrap();

        let serving = gw
            .serving(&slot, &who)
            .await
            .unwrap_or_else(|refused| panic!("{refused:?}"));
        drop(serving);
        assert_eq!(lock(&instances.by_caller).len(), 1);
        let kill = lock(&kills).pop().expect("the instance's server");
        kill.send(()).unwrap();
        eventually("it is forgotten", || lock(&instances.by_caller).is_empty()).await;
    }

    /// An instance that did not open holds no place among those
    /// `max_instances` counts: another caller's request opens one, and then
    /// the first caller is refused one past it.
    #[tokio::test]
    async fn an_instance_that_did_not_open_holds_no_place() {
        let dir = tempfile::tempdir().unwrap();
        let (gw, mut slot, mut options) = per_caller(&dir, &Kills::default());
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let opens = answering(&Kills::default());
        let connect: Connect = {
            let refusing = Arc::clone(&refusing);
            Arc::new(move || match refusing.load(Ordering::SeqCst) {
                true => Box::pin(async { Err(anyhow::anyhow!("refused")) }),
                false => opens(),
            })
        };
        options.instances.max = 1;
        slot.instances = None;
        slot.serve_callers_as(&connect, options);
        let (alice, bob) = (alice(), caller("bob"));
        let (alice, bob) = (
            Who::of(&alice, || unreachable!()),
            Who::of(&bob, || unreachable!()),
        );
        let rule = |refused: Decision| match refused {
            Decision::Deny { rule, .. } => rule,
            other => panic!("{other:?}"),
        };

        let refused = gw.serving(&slot, &alice).await.err().unwrap();
        assert_eq!(rule(refused), "upstream-down");
        assert_eq!(slot.instance_count().unwrap().open, 0);
        refusing.store(false, Ordering::SeqCst);
        let served = gw.serving(&slot, &bob).await;
        assert!(served.is_ok());
        assert_eq!(slot.instance_count().unwrap().open, 1);
        let refused = gw.serving(&slot, &alice).await.err().unwrap();
        assert_eq!(rule(refused), MAX_INSTANCES);
    }

    /// An instance is stopped for being idle only once it serves no request,
    /// and has served none for long enough, and only while it is still its
    /// caller's: one serving a request, or just used, is kept.
    #[tokio::test]
    async fn an_instance_is_idle_only_once_unused_for_long_enough() {
        let dir = tempfile::tempdir().unwrap();
        let (gw, slot, _) = per_caller(&dir, &Kills::default());
        let caller = alice();
        let who = Who::of(&caller, || unreachable!());
        let key = who.caller_key().unwrap();
        let instances = slot.instances.clone().unwrap();
        let serving = gw
            .serving(&slot, &who)
            .await
            .unwrap_or_else(|refused| panic!("{refused:?}"));
        let serial = serving.up.serial;
        let (now, long) = (Duration::ZERO, Duration::from_secs(60));

        assert_eq!(
            instances.forget_idle(&key, serial, now),
            Some(false),
            "serving"
        );
        drop(serving);
        assert_eq!(
            instances.forget_idle(&key, serial, long),
            Some(false),
            "just used"
        );
        assert_eq!(
            instances.forget_idle(&key, serial + 1, now),
            None,
            "not this one"
        );
        assert_eq!(instances.forget_idle(&key, serial, now), Some(true));
        assert_eq!(instances.forget_idle(&key, serial, now), None, "forgotten");
    }

    /// An instance that did not open is forgotten by the last request that
    /// failed to open it, and not while another still waits on it.
    #[tokio::test]
    async fn the_last_request_to_fail_forgets_an_unopened_instance() {
        let dir = tempfile::tempdir().unwrap();
        let (_gw, slot, _) = per_caller(&dir, &Kills::default());
        let instances = slot.instances.clone().unwrap();
        let caller = alice();
        let key = Who::of(&caller, || unreachable!()).caller_key().unwrap();
        let (first, one) = instances.of(&key).ok().unwrap();
        let (second, two) = instances.of(&key).ok().unwrap();
        assert!(Arc::ptr_eq(&first, &second));

        drop(one);
        instances.unopened(&key, &first);
        assert_eq!(instances.count().open, 1, "another still waits on it");
        drop(two);
        instances.unopened(&key, &second);
        assert_eq!(instances.count().open, 0);
    }

    /// An `idle_ms` further off than any clock reaches stops no instance for
    /// being idle, and its watch goes on: one that goes down is forgotten.
    #[tokio::test]
    async fn an_idle_ms_no_clock_reaches_leaves_the_watch_running() {
        let dir = tempfile::tempdir().unwrap();
        let kills = Kills::default();
        let (gw, mut slot, mut options) = per_caller(&dir, &kills);
        options.instances.idle = Some(Duration::MAX);
        slot.instances = None;
        slot.serve_callers_as(&answering(&kills), options);
        let caller = alice();
        let who = Who::of(&caller, || unreachable!());
        let instances = slot.instances.clone().unwrap();

        let serving = gw
            .serving(&slot, &who)
            .await
            .unwrap_or_else(|refused| panic!("{refused:?}"));
        drop(serving);
        // The watch hears the instance is idle, and times how long for.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(instances.count().open, 1, "not stopped");
        let kill = lock(&kills).pop().expect("the instance's server");
        kill.send(()).unwrap();
        eventually("it is forgotten", || instances.count().open == 0).await;
    }
}
