// SPDX-License-Identifier: Apache-2.0
//! `subscriptions/listen`, the 2026-07-28 revision's stream of word that what
//! a list shows changed. A client opens one with a request whose answer stays
//! open: the gateway acknowledges what of the client's filter it honours,
//! tells it of each change it asked for, and ends it with the request's
//! completion result. The request's id names the subscription, and every
//! message on the stream carries it.
//!
//! The gateway judges a stream, records it, and says what is due on it
//! ([`Listening`]). Its transport carries it: an SSE answer over HTTP, lines
//! on stdout over stdio.

use super::caller::{Caller, Who};
use super::subscriptions::{tells, Holding, Key};
use super::{
    clip, deny_reason, judge, lock, read, Gateway, Governance, Inner, IssuedKey, NOT_SERVED,
    URI_KEPT,
};
use mcpdef_audit::Attrs;
use mcpdef_core::wire::{self, error_code, meta_key, WireModel};
use mcpdef_core::{method, Decision, Id, Message};
use mcpdef_policy::uri::{self, Uri};
use mcpdef_policy::Target;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Weak};
use std::time::Instant;
use tokio::sync::watch;

/// How many listen streams may be open at once, every caller's together,
/// unless `[gateway] max_subscriptions` says otherwise.
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 256;

/// The most resources one listen may ask to hear of
/// (`resourceSubscriptions`). Each can cost a subscription upstream, and
/// `[gateway] max_subscriptions` streams of this many bound them all. A
/// listen that names more is refused.
pub const RESOURCE_SUBSCRIPTIONS_MAX: usize = 256;

/// The server a listen stream's record names: the stream is the gateway's
/// own, of every server's lists.
const GATEWAY_SERVER: &str = "(gateway)";

/// The server a refused resource's record names when no server takes it.
const UNROUTED: &str = "(unrouted)";

/// The code a listen the gateway will not open a stream for is refused with:
/// one past `[gateway] max_subscriptions`, or one whose client key is no
/// longer issued. One of those JSON-RPC leaves to the server.
const REFUSED: i64 = -32000;

/// What a `subscriptions/listen` asks to be told of, or what of it the
/// gateway honours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Filter {
    tools: bool,
    prompts: bool,
    resources: bool,
}

impl Filter {
    /// What `msg`'s `params.notifications` asks for: the lists, and the
    /// resources it names (`resourceSubscriptions`) as it names them. Or why
    /// it does not read. The revision requires it; `{}` asks for nothing.
    fn asked(msg: &Message) -> Result<(Filter, Vec<String>), String> {
        let notifications = msg.params.as_ref().and_then(|p| p.get("notifications"));
        let Some(notifications) = notifications else {
            return Err("params.notifications is required: it names what to be told of".into());
        };
        let Some(notifications) = notifications.as_object() else {
            return Err("params.notifications must be an object".into());
        };
        let asks = |field: &str| match notifications.get(field) {
            None | Some(Value::Bool(false)) => Ok(false),
            Some(Value::Bool(true)) => Ok(true),
            Some(_) => Err(format!("params.notifications.{field} must be a boolean")),
        };
        let not_strings = "params.notifications.resourceSubscriptions must be strings";
        let uris = match notifications.get("resourceSubscriptions") {
            None => Vec::new(),
            Some(Value::Array(uris)) => uris
                .iter()
                .map(|uri| uri.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or(not_strings)?,
            Some(_) => return Err(not_strings.into()),
        };
        if uris.len() > RESOURCE_SUBSCRIPTIONS_MAX {
            return Err(format!(
                "params.notifications.resourceSubscriptions names {} resources, more than \
                 the {RESOURCE_SUBSCRIPTIONS_MAX} one stream may hear of",
                uris.len()
            ));
        }
        let filter = Filter {
            tools: asks("toolsListChanged")?,
            prompts: asks("promptsListChanged")?,
            resources: asks("resourcesListChanged")?,
        };
        Ok((filter, uris))
    }

    /// As an acknowledgement names it: each kind honoured, and no other.
    fn as_json(self) -> Value {
        let mut honoured = Map::new();
        for (field, honours) in [
            ("toolsListChanged", self.tools),
            ("promptsListChanged", self.prompts),
            ("resourcesListChanged", self.resources),
        ] {
            if honours {
                honoured.insert(field.into(), true.into());
            }
        }
        Value::Object(honoured)
    }
}

/// How far what `prompts/list` and `resources/list` show may have moved: what
/// a listen stream compares with what it last told.
///
/// Those lists are gathered from the servers when asked, so the gateway does
/// not hold them to compare. A list may have moved when a server that shows
/// some says it did, or when what decides it beyond the servers' own answers
/// moves: a reload that changes an allowlist or the servers, or a server that
/// starts again on a new connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Shown {
    /// A digest each of what decides the two lists beyond the servers'
    /// answers, as of the last change.
    decides: (u64, u64),
    prompts: u64,
    resources: u64,
}

impl Shown {
    /// As `g` stands, nothing moved yet.
    pub(super) fn of(g: &Governance) -> Shown {
        Shown {
            decides: decides(g),
            ..Shown::default()
        }
    }

    /// Follow `g`, as it now stands. Whether either list may have moved.
    pub(super) fn follow(&mut self, g: &Governance) -> bool {
        let (prompts, resources) = decides(g);
        let moved = (prompts != self.decides.0, resources != self.decides.1);
        self.decides = (prompts, resources);
        self.prompts += u64::from(moved.0);
        self.resources += u64::from(moved.1);
        moved.0 || moved.1
    }
}

/// What decides `prompts/list` and `resources/list` beyond the servers' own
/// answers, a digest each: every server whose allowlist shows something of
/// the kind, the connection it is on, and what its allowlist shows.
fn decides(g: &Governance) -> (u64, u64) {
    let mut prompts = std::collections::hash_map::DefaultHasher::new();
    let mut resources = std::collections::hash_map::DefaultHasher::new();
    for slot in &g.upstreams {
        let serial = slot.conn.as_ref().map(|up| up.serial);
        if let Some(globs) = g.policy.prompts(&slot.id) {
            (&slot.id, serial, globs).hash(&mut prompts);
        }
        if let Some(exposed) = g.policy.resources(&slot.id) {
            (&slot.id, serial, format!("{exposed:?}")).hash(&mut resources);
        }
    }
    (prompts.finish(), resources.finish())
}

/// The listen streams open on a gateway.
#[derive(Default)]
pub(super) struct Listeners {
    serial: u64,
    open: HashMap<u64, Opened>,
}

/// One open stream, as the gateway keeps it.
struct Opened {
    /// The SHA-256 of the client key its caller came with, if it came with
    /// one: a reload that no longer issues that key ends the stream.
    key: Option<[u8; 32]>,
    /// Ends it with its completion result, after word of what had changed
    /// as it was ended, and of nothing after.
    end: watch::Sender<Option<Cut>>,
    /// The resources it holds, in its order: a cut of it reads how many
    /// updates each had had.
    held: Arc<[Key]>,
}

/// How far what a stream may be told of had moved as it was found to end:
/// the tools' digest, what decides the prompts' and resources' lists, and how
/// many updates each resource it holds had had.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cut {
    tools: u64,
    shown: Shown,
    resources: Arc<[u64]>,
}

/// A stream's place among those open, until it closes.
struct Place {
    me: Weak<Inner>,
    serial: u64,
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(inner) = self.me.upgrade() {
            lock(&inner.listeners).open.remove(&self.serial);
        }
    }
}

/// What a listen stream carries next.
#[derive(Debug)]
pub enum Heard {
    /// Word of a change the client asked to hear of, tagged with its
    /// subscription.
    Told(Message),
    /// The gateway ends the stream, with the listen request's completion
    /// result. Nothing more goes on it.
    Ended(Message),
}

/// An open listen stream: what the gateway has to say on it, from its
/// acknowledgement to its completion result. Its transport carries it, and
/// dropping it closes it.
pub struct Listening {
    id: Id,
    honoured: Filter,
    /// Each resource it holds, in the order of [`Holding::keys`].
    uris: Vec<Held>,
    tools: watch::Receiver<u64>,
    shown: watch::Receiver<Shown>,
    closing: watch::Receiver<bool>,
    end: watch::Receiver<Option<Cut>>,
    /// What else ends it, if its transport gave it something
    /// ([`ends_with`](Listening::ends_with)).
    ending: Option<watch::Receiver<bool>>,
    /// Rung as a resource it holds changes.
    bell: watch::Receiver<u64>,
    told: (u64, u64, u64),
    /// The list whose word goes first when more than one is due, so that
    /// one that changes all the time cannot hold back word of another. The
    /// resources it holds take a turn after the lists.
    turn: usize,
    /// The resource whose word goes first when more than one changed.
    uri_turn: usize,
    /// What was due as it was found to end: all that goes out before its
    /// completion result.
    last: Option<Cut>,
    /// Who opened it: a resource's change is told only while they may read
    /// it.
    caller: Caller,
    _holding: Holding,
    _bell: Arc<watch::Sender<u64>>,
    _place: Place,
}

/// A resource a stream holds: as the client named it, and how many of its
/// updates the stream has told of.
struct Held {
    asked: String,
    told: u64,
}

impl Listening {
    /// The subscription's id: its listen request's.
    pub fn id(&self) -> &Id {
        &self.id
    }

    /// The first message on the stream: what of the client's filter the
    /// gateway honours. A kind it does not is left out.
    pub fn acknowledged(&self) -> Message {
        let mut honoured = self.honoured.as_json();
        if !self.uris.is_empty() {
            honoured["resourceSubscriptions"] = self
                .uris
                .iter()
                .map(|held| Value::from(held.asked.as_str()))
                .collect::<Value>();
        }
        let mut params = Map::new();
        params.insert("notifications".into(), honoured);
        self.tagged(method::SUBSCRIPTIONS_ACKNOWLEDGED, params)
    }

    /// The listen request's completion result: its answer, which ends the
    /// stream.
    pub fn completion(&self) -> Message {
        Message::result(
            self.id.clone(),
            json!({ "resultType": "complete", "_meta": self.meta() }),
        )
    }

    /// What says, over stdio, that the gateway tore the stream down: the
    /// revision has a server send it, naming the listen request, as it ends
    /// one there.
    pub fn torn_down(&self) -> Message {
        Message::notification(
            method::CANCELLED,
            Some(json!({ "requestId": self.id, "reason": "MCPdef ended the subscription" })),
        )
    }

    /// End it, too, once `ending` holds `true`, as the gateway ending it
    /// would: what its transport ends it by, as the end of a stdio client's
    /// input does.
    pub fn ends_with(mut self, ending: watch::Receiver<bool>) -> Listening {
        self.ending = Some(ending);
        self
    }

    /// What goes on the stream next: word of a change it asked for, once for
    /// each change however many came, or its end. What changed before it was
    /// found to end goes out before the end, and nothing after: word that
    /// keeps coming cannot hold the end back.
    pub async fn next(&mut self) -> Heard {
        loop {
            let seen = self.look();
            if let Some(told) = self.due(&seen) {
                return Heard::Told(told);
            }
            if self.last.is_some() {
                return Heard::Ended(self.completion());
            }
            // Each says what moved; one whose sender is gone, that the
            // gateway is.
            let gone = tokio::select! {
                changed = self.tools.changed() => changed.is_err(),
                changed = self.shown.changed() => changed.is_err(),
                changed = self.bell.changed() => changed.is_err(),
                changed = self.closing.changed() => changed.is_err(),
                changed = self.end.changed() => changed.is_err(),
                changed = changed(&mut self.ending) => changed.is_err(),
            };
            if gone {
                return Heard::Ended(self.completion());
            }
        }
    }

    /// Done once the stream is to end, whatever is still due on it: what a
    /// transport waits on while it cannot yet send more, so that the end
    /// does not wait for it to.
    pub async fn ends(&mut self) {
        while !self.is_ending() {
            let gone = tokio::select! {
                changed = self.closing.changed() => changed.is_err(),
                changed = self.end.changed() => changed.is_err(),
                changed = changed(&mut self.ending) => changed.is_err(),
            };
            if gone {
                return;
            }
        }
    }

    /// Whether the stream is to end: the gateway stops, or ends it, or its
    /// transport does.
    fn is_ending(&self) -> bool {
        *self.closing.borrow()
            || self.end.borrow().is_some()
            || self.ending.as_ref().is_some_and(|ending| *ending.borrow())
    }

    /// How far each list it may be told of has moved: as of now, or, once it
    /// is found to end, as of then. Ended by the gateway, as a key is taken
    /// away, that is no further than the lists had moved as it was ended.
    fn look(&mut self) -> Cut {
        if let Some(last) = &self.last {
            return last.clone();
        }
        // A ring from here on is heard again: the counts are read after it.
        self.bell.borrow_and_update();
        // Under its end's lock, which the gateway takes its cut under as it
        // ends it: what is seen here is either from before that cut, or the
        // cut itself. Looking for the end first and reading the lists after
        // could find no end, then read a change made after it.
        let end = self.end.borrow();
        let tools = *self.tools.borrow_and_update();
        let shown = *self.shown.borrow_and_update();
        let resources = self.counts();
        let now = Cut {
            tools,
            shown,
            resources,
        };
        let cut = end.clone();
        drop(end);
        if let Some(cut) = cut {
            self.last = Some(cut.clone());
            return cut;
        }
        // Ended otherwise, as the gateway stops or the transport ends it: as
        // it is now.
        let ending =
            *self.closing.borrow() || self.ending.as_ref().is_some_and(|ending| *ending.borrow());
        if ending {
            self.last = Some(now.clone());
        }
        now
    }

    /// How many updates each resource it holds has had.
    fn counts(&self) -> Arc<[u64]> {
        let keys = self._holding.keys();
        if keys.is_empty() {
            return Arc::from(Vec::new());
        }
        match self._place.me.upgrade() {
            Some(inner) => lock(&inner.subscriptions).counts(keys).into(),
            None => self.uris.iter().map(|held| held.told).collect(),
        }
    }

    /// Word of a change it asked for and has not been told of, if one is
    /// due as things stood when it looked (`seen`).
    fn due(&mut self, seen: &Cut) -> Option<Message> {
        // Each in its turn, from the one after the last told of: the three
        // lists, then the resources it holds.
        for step in 0..4 {
            let list = (self.turn + step) % 4;
            let told = match list {
                0 if self.honoured.tools && seen.tools != self.told.0 => {
                    self.told.0 = seen.tools;
                    Some(self.tagged(method::TOOLS_LIST_CHANGED, Map::new()))
                }
                1 if self.honoured.prompts && seen.shown.prompts != self.told.1 => {
                    self.told.1 = seen.shown.prompts;
                    Some(self.tagged(method::PROMPTS_LIST_CHANGED, Map::new()))
                }
                2 if self.honoured.resources && seen.shown.resources != self.told.2 => {
                    self.told.2 = seen.shown.resources;
                    Some(self.tagged(method::RESOURCES_LIST_CHANGED, Map::new()))
                }
                3 => self.updated(&seen.resources),
                _ => None,
            };
            if told.is_some() {
                self.turn = list + 1;
                return told;
            }
        }
        None
    }

    /// Word that a resource it holds changed since it last told of one, each
    /// in its turn, while its caller may still read it there. One they may
    /// not read is passed over, its change counted as told.
    fn updated(&mut self, counts: &[u64]) -> Option<Message> {
        let held = self.uris.len();
        for step in 0..held {
            let i = (self.uri_turn + step) % held;
            let Some(&count) = counts.get(i) else {
                continue;
            };
            if count == self.uris[i].told {
                continue;
            }
            self.uris[i].told = count;
            if self.may_read(i) {
                self.uri_turn = i + 1;
                let mut params = Map::new();
                params.insert("uri".into(), Value::from(self.uris[i].asked.as_str()));
                return Some(self.tagged(method::RESOURCES_UPDATED, params));
            }
        }
        None
    }

    /// Whether its caller may read the `i`th resource it holds, on the server
    /// it holds it on, as the governance now stands: a reload may have moved
    /// it to another server, or taken it from them.
    fn may_read(&self, i: usize) -> bool {
        let Some(gw) = Gateway::upgrade(&self._place.me) else {
            return false;
        };
        let (server, normal) = &self._holding.keys()[i];
        let Ok(uri) = uri::normalize(normal) else {
            return false;
        };
        let g = gw.inner.governance.load();
        let who = Who::of(&self.caller, || read(&gw.inner.agent).clone());
        gw.readable(&g, &who, &uri)
            .is_ok_and(|index| g.upstreams[index].id == *server)
    }

    /// `kind`, with `params` and the subscription's id in its `_meta`.
    fn tagged(&self, kind: &str, mut params: Map<String, Value>) -> Message {
        params.insert("_meta".into(), self.meta());
        Message::notification(kind, Some(Value::Object(params)))
    }

    fn meta(&self) -> Value {
        let mut meta = Map::new();
        meta.insert(meta_key::SUBSCRIPTION_ID.into(), json!(self.id));
        Value::Object(meta)
    }
}

/// The next change `ending` holds, if there is one to watch; never, if not.
async fn changed(
    ending: &mut Option<watch::Receiver<bool>>,
) -> Result<(), watch::error::RecvError> {
    match ending {
        Some(ending) => ending.changed().await,
        None => std::future::pending().await,
    }
}

impl Gateway {
    /// Open the listen stream a 2026-07-28 client's `subscriptions/listen`,
    /// `msg` under `id`, asks for, as `caller`. The transport carries it.
    ///
    /// It honours word of each list the gateway offers: `tools/list` always,
    /// `prompts/list` and `resources/list` when some server's allowlist shows
    /// something of the kind. Of the resources it names
    /// (`resourceSubscriptions`), it honours each the caller may read, on a
    /// server that tells of it changing ([`grant`](Gateway::grant)), and
    /// leaves the rest out of the acknowledgement. Each stream open is
    /// recorded, under the server `(gateway)`, and so is each resource the
    /// read rules refuse it, under its server.
    ///
    /// The answer to send instead, recorded as a refusal where one is: to a
    /// legacy request (the method is the 2026-07-28 revision's), one whose
    /// filter does not read, and one past `[gateway] max_subscriptions`.
    pub async fn listen(
        &self,
        id: Id,
        msg: &Message,
        caller: &Caller,
    ) -> Result<Listening, Box<Message>> {
        let started = Instant::now();
        // What it is told of is what changes from here: a change while its
        // open is recorded is one it hears of, after its acknowledgement.
        // Taken before the config it is judged by is read, so that what that
        // config honours is never already behind the baseline: a reload
        // between the two is told, not lost.
        let mut tools = self.inner.listed.subscribe();
        let mut shown = self.inner.shown.subscribe();
        let told = {
            let shown = *shown.borrow_and_update();
            (*tools.borrow_and_update(), shown.prompts, shown.resources)
        };
        let g = self.inner.governance.load_full();
        let mut who = Who::of(caller, || read(&self.inner.agent).clone());
        if let Some(trace) = wire::traceparent(msg).and_then(mcpdef_audit::otlp::traceparent) {
            who.trace = Some(trace);
        }
        let listen = Some(method::SUBSCRIPTIONS_LISTEN);
        if WireModel::of(msg) != Some(WireModel::Modern) {
            let refused = self.refuse(&g, id, method::SUBSCRIPTIONS_LISTEN, &who, NOT_SERVED);
            return Err(Box::new(refused.await));
        }
        let (asked, uris) = match Filter::asked(msg) {
            Ok(asked) => asked,
            Err(why) => {
                let dec = Decision::Deny {
                    rule: "invalid-request".into(),
                    reason: why.clone(),
                };
                self.audit(&g, &who, &dec, listen, None, GATEWAY_SERVER, started)
                    .await;
                return Err(Box::new(Message::error(
                    id,
                    error_code::INVALID_PARAMS,
                    why,
                )));
            }
        };
        let honoured = Filter {
            tools: asked.tools,
            prompts: asked.prompts && g.policy.exposes_prompts(),
            resources: asked.resources && g.policy.exposes_resources(),
        };
        // The resources it may hear of. A refusal is recorded once the stream
        // is let in. Each is held once, as the client first named it.
        let mut named = HashSet::new();
        let mut held = HashSet::new();
        let mut granted = Vec::new();
        let mut refused = Vec::new();
        for raw in &uris {
            if !named.insert(raw.as_str()) {
                continue;
            }
            match self.grant(&g, &who, raw) {
                Ok(key) => {
                    if held.insert(key.clone()) {
                        granted.push((raw.clone(), key));
                    }
                }
                Err(Some(refusal)) => refused.push(refusal),
                Err(None) => {}
            }
        }
        let bell = Arc::new(watch::channel(0).0);
        // Its place among those open, taken under the lock, against the cap
        // and the keys as they stand there: two at once cannot both take the
        // last, a reload's lower cap holds from the moment it is in force,
        // and a key a reload takes away opens nothing after its streams are
        // ended (see `end_revoked`).
        let place = {
            let mut listeners = lock(&self.inner.listeners);
            let now = self.inner.governance.load();
            // Its key gone, or a role it came with that its key no longer
            // holds: let in as a reload took it.
            let taken = caller.key.and_then(|digest| {
                let roles = caller.principal.as_ref().map_or(&[][..], |p| &p.roles[..]);
                match now.keys.iter().find(|issued| issued.digest == digest) {
                    None => Some("the client key it came with is no longer issued".to_string()),
                    Some(key) if roles.iter().any(|role| !key.roles.contains(role)) => {
                        Some(format!(
                            "the client key it came with, {}, no longer holds every role it \
                             came with",
                            key.name
                        ))
                    }
                    Some(_) => None,
                }
            });
            if let Some(reason) = taken {
                Err(Decision::Deny {
                    rule: "key-revoked".into(),
                    reason,
                })
            } else if listeners.open.len() >= now.max_subscriptions {
                Err(Decision::Deny {
                    rule: "subscriptions-full".into(),
                    reason: format!(
                        "{} listen streams are open, the most [gateway] max_subscriptions allows",
                        now.max_subscriptions
                    ),
                })
            } else {
                listeners.serial += 1;
                let serial = listeners.serial;
                let (end, ended) = watch::channel(None);
                let keys = granted.iter().map(|(_, key)| key.clone()).collect();
                let (holding, counts) = self.hold(serial, keys, &bell);
                listeners.open.insert(
                    serial,
                    Opened {
                        key: caller.key,
                        end,
                        held: Arc::clone(holding.keys()),
                    },
                );
                let me = Arc::downgrade(&self.inner);
                Ok((ended, Place { me, serial }, holding, counts))
            }
        };
        let (end, place, holding, counts) = match place {
            Ok(place) => place,
            Err(dec) => {
                self.audit(&g, &who, &dec, listen, None, GATEWAY_SERVER, started)
                    .await;
                let why = format!("MCPdef denied: {}", deny_reason(&dec));
                return Err(Box::new(Message::error(id, REFUSED, why)));
            }
        };
        self.audit(
            &g,
            &who,
            &Decision::Allow,
            listen,
            None,
            GATEWAY_SERVER,
            started,
        )
        .await;
        for (dec, server, uri) in &refused {
            let attrs = Attrs {
                uri: Some(uri.clone()),
                ..Attrs::default()
            };
            self.audit_with(&g, &who, dec, listen, None, server, started, attrs)
                .await;
        }
        let uris = granted
            .into_iter()
            .zip(counts)
            .map(|((asked, _), told)| Held { asked, told })
            .collect();
        Ok(Listening {
            id,
            honoured,
            uris,
            tools,
            shown,
            closing: self.inner.closing.subscribe(),
            end,
            ending: None,
            bell: bell.subscribe(),
            told,
            turn: 0,
            uri_turn: 0,
            last: None,
            caller: caller.clone(),
            _holding: holding,
            _bell: bell,
            _place: place,
        })
    }

    /// Whether a listen may hold `raw`, and where: on the server it routes
    /// to, in normal form, when its caller may read it there
    /// ([`readable`](Gateway::readable)) and that server's connection
    /// [`tells`] of it changing. A refusal the read rules make comes with the
    /// server it is recorded under and the URI as recorded: no more of it
    /// than the ledger keeps of a refused URI ([`URI_KEPT`]), since the
    /// caller chose it. One only because the server cannot tell of it is no
    /// refusal, and is not recorded.
    fn grant(
        &self,
        g: &Governance,
        who: &Who<'_>,
        raw: &str,
    ) -> Result<Key, Option<(Decision, String, String)>> {
        let uri = match uri::normalize(raw) {
            Ok(uri) => uri,
            Err(refused) => {
                let kept = clip(raw, URI_KEPT);
                let dec = Decision::Deny {
                    rule: "uri-refused".into(),
                    reason: format!("resource '{kept}' {refused}"),
                };
                return Err(Some((dec, UNROUTED.into(), kept.to_string())));
            }
        };
        let index = self.readable(g, who, &uri).map_err(|(dec, server)| {
            let kept = clip(uri.as_str(), URI_KEPT).to_string();
            Some((dec, server, kept))
        })?;
        let slot = &g.upstreams[index];
        // A per-caller server's resources are its callers' instances', and a
        // stream holds no subscription on one: it hears nothing of it, as of
        // a server that tells of no change to a resource.
        if slot.instances.is_some() || !slot.conn.as_deref().is_some_and(tells) {
            return Err(None);
        }
        Ok((slot.id.clone(), uri.as_str().to_string()))
    }

    /// The server `uri` routes to, if `who` may read it there, as a
    /// `resources/read` of it is judged without its rate limit: that
    /// server's allowlist takes it, and the policy rules and RBAC let them.
    /// Or what refuses it, with the server it is recorded under.
    fn readable(
        &self,
        g: &Governance,
        who: &Who<'_>,
        uri: &Uri,
    ) -> Result<usize, (Decision, String)> {
        let Some(index) = self.route_resource(g, uri) else {
            let dec = Decision::Deny {
                rule: "resource-not-allowed".into(),
                reason: format!("no server's resource allowlist takes '{uri}'"),
            };
            return Err((dec, UNROUTED.into()));
        };
        let server = &g.upstreams[index].id;
        let decision = g.policy.decide_resource(server, uri);
        if !decision.is_allow() {
            return Err((decision, server.clone()));
        }
        if let Some(dec) = judge(g, who, server, Target::Resource(uri), &Value::Null) {
            return Err((dec, server.clone()));
        }
        Ok(index)
    }

    /// Record a `subscriptions/listen`, `msg`, that its transport refused
    /// before the gateway could judge it, for `why`, as a refusal under the
    /// server `(gateway)`: an HTTP client whose `Accept` cannot take the
    /// stream that is its answer.
    pub async fn listen_refused(&self, msg: &Message, caller: &Caller, why: &str) {
        let started = Instant::now();
        let g = self.inner.governance.load_full();
        let mut who = Who::of(caller, || read(&self.inner.agent).clone());
        if let Some(trace) = wire::traceparent(msg).and_then(mcpdef_audit::otlp::traceparent) {
            who.trace = Some(trace);
        }
        let dec = Decision::Deny {
            rule: "invalid-request".into(),
            reason: why.into(),
        };
        let listen = Some(method::SUBSCRIPTIONS_LISTEN);
        self.audit(&g, &who, &dec, listen, None, GATEWAY_SERVER, started)
            .await;
    }

    /// Word from upstream `id`, on its connection `serial`, that what it
    /// lists of `kind` (`notifications/prompts/list_changed` or
    /// `notifications/resources/list_changed`) changed. Each listen stream
    /// that asked is told, when that upstream's allowlist shows something of
    /// the kind. Word on a connection since replaced is of a list no longer
    /// shown, and is not passed on.
    pub(super) fn heard_list_changed(&self, id: &str, serial: u64, kind: &str) {
        let g = self.inner.governance.load();
        let current = g
            .upstreams
            .iter()
            .any(|slot| slot.id == id && slot.conn.as_ref().is_some_and(|up| up.serial == serial));
        if current {
            let prompts = kind == method::PROMPTS_LIST_CHANGED;
            let resources = kind == method::RESOURCES_LIST_CHANGED;
            self.shown_moved(&g, id, prompts, resources);
        }
    }

    /// Upstream `id` went down: what its allowlist showed of prompts and
    /// resources is shown no more, as it no longer answers, and each listen
    /// stream that asked is told. That it is up again is told by what
    /// decides those lists: it is on a new connection.
    pub(super) fn went_down(&self, id: &str) {
        let g = self.inner.governance.load();
        self.shown_moved(&g, id, true, true);
    }

    /// What upstream `id` shows of prompts, and of resources, may have
    /// moved: of each kind its allowlist in `g` shows something of.
    fn shown_moved(&self, g: &Governance, id: &str, prompts: bool, resources: bool) {
        let prompts = prompts && g.policy.prompts(id).is_some();
        let resources = resources && g.policy.resources(id).is_some();
        if prompts || resources {
            self.inner.shown.send_modify(|shown| {
                shown.prompts += u64::from(prompts);
                shown.resources += u64::from(resources);
            });
        }
    }

    /// End each listen stream in `listeners` whose caller came with a client
    /// key that `keys`, taking the place of `before`, does not issue, or
    /// issues without a role `before` gave it. [`set_keys`](Gateway::set_keys)
    /// calls it under the registry's lock, where a stream is let in against
    /// the keys in force too, and before it publishes `keys`: a sweep that
    /// comes late cannot end a stream newer keys let in, and a stream let in
    /// as its key, or a role of it, is taken away is either ended here or
    /// refused.
    pub(super) fn end_revoked(
        &self,
        listeners: &Listeners,
        before: &[IssuedKey],
        keys: &[IssuedKey],
    ) {
        let taken = |digest: [u8; 32]| {
            let find =
                |keys: &[IssuedKey]| keys.iter().find(|issued| issued.digest == digest).cloned();
            match (find(before), find(keys)) {
                (_, None) => true,
                (Some(was), Some(now)) => was.roles.iter().any(|role| !now.roles.contains(role)),
                (None, Some(_)) => false,
            }
        };
        for opened in listeners.open.values() {
            if opened.key.is_some_and(taken) {
                // What it is told of before its end is what had changed by
                // now, its key still issued: a change after is not its to
                // hear of. The cut is taken under its end's lock, which its
                // stream looks at the lists under (`Listening::look`): so it
                // either looked before the cut, or sees the end, and the cut.
                // One ended already keeps the cut it was ended at.
                opened.end.send_if_modified(|end| {
                    let ends = end.is_none();
                    if ends {
                        let resources = if opened.held.is_empty() {
                            Arc::from(Vec::new())
                        } else {
                            lock(&self.inner.subscriptions).counts(&opened.held).into()
                        };
                        *end = Some(Cut {
                            tools: *self.inner.listed.borrow(),
                            shown: *self.inner.shown.borrow(),
                            resources,
                        });
                    }
                    ends
                });
            }
        }
    }

    /// How many listen streams are open.
    pub fn listening(&self) -> usize {
        lock(&self.inner.listeners).open.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listen(notifications: Value) -> Message {
        Message::request(
            Id::Num(1),
            method::SUBSCRIPTIONS_LISTEN,
            Some(json!({ "notifications": notifications })),
        )
    }

    #[test]
    fn a_filter_reads_what_it_asks_for_and_no_more() {
        let asked = Filter::asked(&listen(json!({
            "toolsListChanged": true,
            "promptsListChanged": false,
            "resourceSubscriptions": ["file:///a"],
        })));
        assert_eq!(
            asked,
            Ok((
                Filter {
                    tools: true,
                    ..Filter::default()
                },
                vec!["file:///a".to_string()]
            ))
        );
        // Asking for nothing is asking.
        assert_eq!(
            Filter::asked(&listen(json!({}))),
            Ok((Filter::default(), Vec::new()))
        );
    }

    #[test]
    fn a_filter_naming_more_resources_than_one_stream_may_hear_of_is_refused() {
        let named = |n: usize| {
            let uris: Vec<String> = (0..n).map(|i| format!("file:///{i}")).collect();
            Filter::asked(&listen(json!({ "resourceSubscriptions": uris })))
        };
        assert_eq!(named(RESOURCE_SUBSCRIPTIONS_MAX).unwrap().1.len(), 256);
        let refused = named(RESOURCE_SUBSCRIPTIONS_MAX + 1).unwrap_err();
        assert!(refused.contains("257 resources"), "{refused}");
    }

    #[test]
    fn a_filter_that_does_not_read_is_refused() {
        // The revision requires one.
        for params in [
            None,
            Some(json!({})),
            Some(json!({ "notifications": null })),
        ] {
            let msg = Message::request(Id::Num(1), method::SUBSCRIPTIONS_LISTEN, params.clone());
            assert!(Filter::asked(&msg).is_err(), "{params:?}");
        }
        for notifications in [
            json!("all"),
            json!({ "toolsListChanged": "yes" }),
            json!({ "resourceSubscriptions": "file:///a" }),
            json!({ "resourceSubscriptions": [1] }),
            json!({ "resourceSubscriptions": ["file:///a", null] }),
            json!({ "resourceSubscriptions": null }),
        ] {
            assert!(
                Filter::asked(&listen(notifications.clone())).is_err(),
                "{notifications}"
            );
        }
    }

    #[test]
    fn an_acknowledgement_names_each_kind_honoured_and_no_other() {
        let honoured = Filter {
            tools: true,
            prompts: false,
            resources: true,
        };
        assert_eq!(
            honoured.as_json(),
            json!({ "toolsListChanged": true, "resourcesListChanged": true })
        );
        assert_eq!(Filter::default().as_json(), json!({}));
    }

    /// A gateway with no upstream, and the directory its ledger is in.
    fn gateway() -> (Gateway, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let ledger = mcpdef_audit::Ledger::open(dir.path().join("audit.log")).unwrap();
        let gw = Gateway::new(mcpdef_policy::Policy::new(), ledger, "agent:test");
        (gw, dir)
    }

    /// A 2026-07-28 `subscriptions/listen` asking for `notifications`.
    fn modern(notifications: Value) -> Message {
        Message::request(
            Id::Num(1),
            method::SUBSCRIPTIONS_LISTEN,
            Some(json!({
                "_meta": { meta_key::PROTOCOL_VERSION: wire::SPEC_2026_07_28 },
                "notifications": notifications,
            })),
        )
    }

    #[tokio::test]
    async fn word_that_keeps_coming_cannot_hold_the_end_back() {
        let (gw, _dir) = gateway();
        let asks = modern(json!({ "promptsListChanged": true }));
        let mut listening = gw
            .listen(Id::Num(1), &asks, &Caller::default())
            .await
            .unwrap();
        // No server here shows prompts: as if one did.
        listening.honoured.prompts = true;
        let another = || gw.inner.shown.send_modify(|shown| shown.prompts += 1);
        another();
        gw.shut_down();
        // Each time the stream is asked what is next, a list has changed
        // again: what had changed by the end goes out, then the end.
        let mut told = Vec::new();
        let completion = loop {
            another();
            let next = tokio::time::timeout(std::time::Duration::from_secs(10), listening.next());
            match next.await.expect("the stream goes on") {
                Heard::Told(word) => told.push(word),
                Heard::Ended(completion) => break completion,
            }
            assert!(told.len() <= 1, "the end is held back: {told:?}");
        };
        assert_eq!(told.len(), 1);
        assert_eq!(completion, listening.completion());
    }

    #[tokio::test]
    async fn a_transport_can_end_a_stream_as_the_gateway_does() {
        let (gw, _dir) = gateway();
        let asks = modern(json!({ "toolsListChanged": true }));
        let (input_ended, ending) = watch::channel(false);
        let listening = gw
            .listen(Id::Num(1), &asks, &Caller::default())
            .await
            .unwrap();
        let mut listening = listening.ends_with(ending);
        input_ended.send_replace(true);
        let next = tokio::time::timeout(std::time::Duration::from_secs(10), listening.next());
        match next.await.expect("the stream ends") {
            Heard::Ended(completion) => assert_eq!(completion, listening.completion()),
            Heard::Told(word) => panic!("told {word:?}"),
        }
        tokio::time::timeout(std::time::Duration::from_secs(10), listening.ends())
            .await
            .expect("it is to end");
    }

    #[tokio::test]
    async fn a_change_after_its_key_is_taken_away_is_not_told() {
        let (gw, _dir) = gateway();
        let token = "mcpdef_key_watching";
        let issued = crate::gateway::IssuedKey {
            name: "watching".into(),
            digest: crate::gateway::key_digest(token),
            roles: vec![],
        };
        gw.set_keys(vec![issued]);
        let caller = Caller {
            key: Some(crate::gateway::key_digest(token)),
            ..Caller::default()
        };
        let asks = modern(json!({ "promptsListChanged": true }));
        let mut listening = gw.listen(Id::Num(1), &asks, &caller).await.unwrap();
        listening.honoured.prompts = true;
        // Its key is taken away, and then the prompts change.
        gw.set_keys(vec![]);
        gw.inner.shown.send_modify(|shown| shown.prompts += 1);
        let next = tokio::time::timeout(std::time::Duration::from_secs(10), listening.next());
        match next.await.expect("the stream ends") {
            Heard::Ended(completion) => assert_eq!(completion, listening.completion()),
            Heard::Told(word) => panic!("told of a change after its key went: {word:?}"),
        }
    }

    #[tokio::test]
    async fn a_list_that_keeps_changing_does_not_hold_back_word_of_another() {
        let (gw, _dir) = gateway();
        let asks = modern(json!({ "toolsListChanged": true, "promptsListChanged": true }));
        let mut listening = gw
            .listen(Id::Num(1), &asks, &Caller::default())
            .await
            .unwrap();
        listening.honoured.prompts = true;
        gw.inner.shown.send_modify(|shown| shown.prompts += 1);
        // The tools change again before each time it is asked what is next.
        let mut told = Vec::new();
        for round in 1..=4u64 {
            gw.inner
                .listed
                .send_modify(|digest| *digest = digest.wrapping_add(round));
            let next = tokio::time::timeout(std::time::Duration::from_secs(10), listening.next());
            match next.await.expect("word comes") {
                Heard::Told(word) => told.push(word.method().unwrap_or_default().to_string()),
                Heard::Ended(_) => panic!("ended"),
            }
        }
        assert!(
            told.iter().any(|kind| kind == method::PROMPTS_LIST_CHANGED),
            "{told:?}"
        );
    }
}
