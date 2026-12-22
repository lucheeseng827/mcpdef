// SPDX-License-Identifier: Apache-2.0
//! `mcpdef-conform` — what an MCP server does, found by asking it, and never
//! by calling a tool.
//!
//! [`run`] opens a server once for each probe, over stdio or HTTP, and says:
//! - **which revisions it speaks**: 2024-11-05, 2025-03-26, 2025-06-18 and
//!   2025-11-25, each asked for with an `initialize` that names it, and
//!   2026-07-28 with `server/discover`; and what it answers an `initialize`
//!   that names a revision no server speaks ([`UNKNOWN_REVISION`]);
//! - **its handshake**: whether it takes `initialize`, whether it serves a
//!   request that carries its own `_meta`, and over Streamable HTTP, whether
//!   it requires the session it gives, what it does with one it never gave,
//!   and whether a `DELETE` ends the one it gave;
//! - **its tools**, as `tools/list` gives them, under the newest revision it
//!   speaks: each one's digest, as `mcpdef pin` makes it; the keywords of
//!   each schema checked for the kind of value JSON Schema gives each; names
//!   two tools share, and names outside the charset
//!   2025-11-25 sets; tools with no description; and what each one's
//!   annotations claim, recorded as claims;
//! - **its error discipline**: what it answers a method it does not have, and
//!   a request that is not JSON-RPC 2.0, its `jsonrpc` being `"1.0"`, and
//!   whether it still serves after them.
//!
//! It never sends `tools/call`: no message it sends gets past
//! `probe::Probe::send` as one. So what it reports is what the server says of
//! itself and of its tools, not what a tool does when it is called. Each
//! session a server gives it, it ends with a `DELETE` once done with it, as a
//! client that no longer needs one is to.
//!
//! [`run`] opens the server as a [`Target`] names it; [`run_with`] opens it
//! as a [`Dial`] does: with a configured server's environment, its
//! credentials and its TLS, say. A [`Report`] serialized is the report for
//! scripts; displayed, it is the report for people, a line for each check.

mod dial;
mod probe;
mod schema;
mod tools;

pub use dial::{http_client, Connection, Dial, Plain};
pub use probe::Seen;
pub use tools::{Claims, Tool, NAMES_SINCE};

use mcpdef_core::method;
use mcpdef_core::wire::{error_code, meta_key, SPEC_2026_07_28};
use mcpdef_transport::{Binding, HttpClient};
use probe::{Era, Probe};
use serde::Serialize;
use serde_json::{json, Value};
use std::time::Duration;

/// The format of the report [`run`] makes, which it says as its `format`.
pub const REPORT_FORMAT: u64 = 1;

/// The revisions asked for with an `initialize` naming each, oldest first.
pub const BY_INITIALIZE: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// A revision no server speaks: what a server answers an `initialize` naming
/// it is how it meets a client newer than itself. It is to answer with a
/// revision it does speak.
pub const UNKNOWN_REVISION: &str = "2099-01-01";

/// A method no server has, asked for to see how a server refuses one.
pub const UNKNOWN_METHOD: &str = "mcpdef/conform-unknown-method";

/// A session no server gave, sent to see what a server does with one.
pub const UNKNOWN_SESSION: &str = "mcpdef-conform-unknown-session";

/// What every report says of itself.
pub const NOTE: &str = "conform calls no tool: it reports what the server says of itself and \
     of its tools, not what a tool does when it is called";

/// The id of each check a report makes, in the order it makes them. Every
/// report makes every one.
pub const CHECKS: [&str; 17] = [
    "revision.2024-11-05",
    "revision.2025-03-26",
    "revision.2025-06-18",
    "revision.2025-11-25",
    "revision.2026-07-28",
    "revision.unknown",
    "session.unknown",
    "session.end",
    "tools.list",
    "tools.unique",
    "tools.names",
    "tools.descriptions",
    "tools.schemas",
    "tools.annotations",
    "errors.unknown-method",
    "errors.malformed",
    "errors.still-serving",
];

/// How many pages of `tools/list` are read, at most.
const MOST_PAGES: usize = 100;

/// How many names a check's words list, at most.
const NAMED: usize = 5;

/// Where the server is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Target {
    /// A command, started once for each probe, spoken to on its stdin and
    /// its stdout.
    Stdio { command: Vec<String> },
    /// An endpoint over HTTP: Streamable HTTP, or the 2024-11-05 HTTP+SSE
    /// bridge.
    Http { url: String },
}

/// How conform probes, and what its report calls the server.
#[derive(Debug, Clone)]
pub struct Options {
    /// How long it waits for each answer.
    pub timeout: Duration,
    /// Over HTTP, the binding it reaches the server by from the first
    /// request: `None` tries Streamable HTTP, and falls back to the
    /// 2024-11-05 bridge.
    pub binding: Option<Binding>,
    /// What the report calls the server: a configured server's id, say.
    pub name: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            timeout: Duration::from_secs(10),
            binding: None,
            name: None,
        }
    }
}

/// What conform found.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// [`REPORT_FORMAT`].
    pub format: u64,
    /// What the caller calls the server, when it says: [`Options::name`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub target: Target,
    /// Always `false`: conform calls no tool.
    pub calls_tools: bool,
    /// [`NOTE`].
    pub note: &'static str,
    /// The `serverInfo` it gave, the first time it gave one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<Value>,
    /// Each revision asked for, oldest first, with what came of it.
    pub revisions: Vec<Revision>,
    /// What it answered an `initialize` naming [`UNKNOWN_REVISION`].
    pub unknown_revision: Revision,
    pub handshake: Handshake,
    pub tools: Tools,
    pub errors: Errors,
    /// Each check, with what it found.
    pub checks: Vec<Check>,
}

impl Report {
    /// Whether the server answered anything at all: a result, an error, or
    /// an HTTP refusal.
    pub fn reached(&self) -> bool {
        self.revisions
            .iter()
            .chain([&self.unknown_revision])
            .any(|revision| answered(&revision.seen))
    }

    /// The checks of `required`, each by its id, that did not pass, in the
    /// order the report makes them.
    pub fn unmet(&self, required: &[&str]) -> Vec<&Check> {
        self.checks
            .iter()
            .filter(|check| check.status != Status::Pass && required.contains(&check.id.as_str()))
            .collect()
    }

    /// How many checks came to each status, in a line.
    fn tally(&self) -> String {
        let of = |status: Status| self.checks.iter().filter(|c| c.status == status).count();
        format!(
            "{}: {} pass, {} warn, {} fail, {} info, {} skip",
            counted(self.checks.len(), "check"),
            of(Status::Pass),
            of(Status::Warn),
            of(Status::Fail),
            of(Status::Info),
            of(Status::Skip)
        )
    }
}

/// The report for people: what was probed, what the server says it is, how
/// it opens and what tools it lists, and then each check, a line each, and
/// how many came to what. Whatever the server sent is shown with each control
/// character in it written as its escape, so that none can end a line or
/// move a terminal's cursor.
impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let target = match &self.target {
            Target::Stdio { command } => format!("stdio: {}", command.join(" ")),
            Target::Http { url } => format!("http: {url}"),
        };
        writeln!(f, "target     {}", plain(&target))?;
        if let Some(name) = &self.name {
            writeln!(f, "name       {}", plain(name))?;
        }
        if let Some(server) = &self.server {
            writeln!(f, "server     {}", plain(&who(server)))?;
        }
        writeln!(f, "handshake  {}", self.handshake.said())?;
        writeln!(f, "tools      {}", plain(&self.tools.said()))?;
        writeln!(f)?;
        let width = self.checks.iter().map(|c| c.id.len()).max().unwrap_or(0);
        for check in &self.checks {
            writeln!(
                f,
                "{}  {:<width$}  {}",
                check.status,
                check.id,
                plain(&check.detail)
            )?;
        }
        writeln!(f)?;
        writeln!(f, "{}", self.tally())?;
        write!(f, "{NOTE}")
    }
}

/// One revision, asked for.
#[derive(Debug, Clone, Serialize)]
pub struct Revision {
    pub revision: String,
    /// How it was asked for: `initialize`, or `server/discover`.
    pub asked_with: &'static str,
    pub spoken: bool,
    pub seen: Seen,
    /// The revision an `initialize` result named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered: Option<String>,
    /// The revisions a `server/discover` result listed, or an
    /// unsupported-version error named.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub supported: Vec<String>,
}

/// How the server opens.
#[derive(Debug, Clone, Serialize)]
pub struct Handshake {
    /// Whether it takes `initialize`: it answered one with a result.
    pub initialize: bool,
    /// Whether it serves a request that carries its own `_meta`, as
    /// 2026-07-28 has every request do: it answered `server/discover` so.
    pub meta: bool,
    /// Over HTTP, the binding its first request settled, as the transport
    /// took it: `streamable` once the endpoint took a POST, `sse`, the
    /// 2024-11-05 bridge, once its stream named where to post. `None` when the
    /// first request settled none: its connection failed, or it was refused.
    /// What came of the request is its revision's `seen`: a server can take
    /// the POST, and answer nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<&'static str>,
    /// Over Streamable HTTP, once an `initialize` is answered: `required`
    /// when it refuses a request without the session it gave, `optional`
    /// when it serves one, `none` when it gave none, and `unclear` when the
    /// request had no answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<&'static str>,
    /// What it did with a request without the session it gave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub without_session: Option<Seen>,
    /// What it did with a request under a session it never gave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_session: Option<Seen>,
    /// What it did with the `DELETE` that ends the session it gave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_session: Option<Seen>,
    /// What it did with a request under that session, once it took the
    /// `DELETE`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_session: Option<Seen>,
}

impl Handshake {
    /// How it opens, in a line, as its members say.
    fn said(&self) -> String {
        let yes = |b: bool| if b { "yes" } else { "no" };
        let mut said = format!(
            "initialize: {}, meta: {}",
            yes(self.initialize),
            yes(self.meta)
        );
        if let Some(binding) = self.binding {
            said.push_str(&format!(", binding: {binding}"));
        }
        if let Some(session) = self.session {
            said.push_str(&format!(", session: {session}"));
        }
        said
    }
}

/// Its tools, as `tools/list` gives them.
#[derive(Debug, Clone, Serialize)]
pub struct Tools {
    /// The revision they were listed under; `None` when it speaks none.
    pub listed_under: Option<String>,
    /// What its `tools/list` came to: a result, or why there was none. `None`
    /// when it was not asked.
    pub seen: Option<Seen>,
    /// How many pages it gave.
    pub pages: usize,
    pub tools: Vec<Tool>,
    /// The names more than one tool has.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shared_names: Vec<String>,
    /// What went wrong with the listing, besides any one tool.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

impl Tools {
    /// The tools it lists, in a line: how many, under which revision, and
    /// the first names.
    fn said(&self) -> String {
        let Some(under) = &self.listed_under else {
            return "not listed: there is no revision it speaks to list them under".to_string();
        };
        let names: Vec<String> = self
            .tools
            .iter()
            .map(|tool| tool.name.clone().unwrap_or_else(|| "(no name)".to_string()))
            .collect();
        match names.is_empty() {
            true => format!("0 tools, under {under}"),
            false => format!(
                "{}, under {under}: {}",
                counted(names.len(), "tool"),
                listed(&names)
            ),
        }
    }
}

/// What it answers what it is not to serve. `None` where it was not asked.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Errors {
    /// What it answered a request for [`UNKNOWN_METHOD`].
    pub unknown_method: Option<Seen>,
    /// What it answered a request that is not JSON-RPC 2.0, its `jsonrpc`
    /// being `"1.0"`, all else as its revision has it: a `ping`, or from
    /// 2026-07-28 on, a `server/discover`.
    pub malformed: Option<Seen>,
    /// What it answered the same request, as it should be, after both.
    pub still_serving: Option<Seen>,
}

/// One check, by an id a later run, or a `--require`, can name.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Check {
    pub id: String,
    pub status: Status,
    pub detail: String,
}

/// What a check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// As a revision has it.
    Pass,
    /// Short of what a revision says a server should do.
    Warn,
    /// Short of what a revision says a server must do.
    Fail,
    /// Neither: what it does, said. A revision it does not speak, say.
    Info,
    /// Not checked, and why.
    Skip,
}

/// As the report for scripts has it: `pass`, `warn`, `fail`, `info` or
/// `skip`.
impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Status::Pass => "pass",
            Status::Warn => "warn",
            Status::Fail => "fail",
            Status::Info => "info",
            Status::Skip => "skip",
        })
    }
}

/// How the server is reached: how each connection is opened, how long each
/// answer is waited for, and over HTTP, the binding its first answer settled
/// on.
struct Reach<'d, D> {
    dial: &'d D,
    timeout: Duration,
    binding: Option<Binding>,
}

// Whatever `D` is: it is only borrowed.
impl<D> Clone for Reach<'_, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D> Copy for Reach<'_, D> {}

impl<D: Dial> Reach<'_, D> {
    async fn connect(&self, era: Era) -> Result<Probe, Seen> {
        Probe::connect(self.dial, era, self.timeout, self.binding).await
    }
}

/// How a connection opens: with an `initialize` naming a revision, or not
/// at all, each request carrying its own `_meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Opening {
    Legacy(String),
    Modern,
}

impl Opening {
    fn revision(&self) -> &str {
        match self {
            Opening::Legacy(revision) => revision,
            Opening::Modern => SPEC_2026_07_28,
        }
    }
}

/// Probe the server at `target`, as the crate's documentation says, each
/// connection opened as `target` names it ([`Plain`]).
pub async fn run(target: &Target, options: &Options) -> Report {
    run_with(target, &Plain(target), options).await
}

/// Probe the server, as the crate's documentation says, each connection
/// opened as `dial` opens it: the report says it was `target`.
pub async fn run_with(target: &Target, dial: &impl Dial, options: &Options) -> Report {
    let mut reach = Reach {
        dial,
        timeout: options.timeout,
        binding: options.binding,
    };

    // The binding is settled by the request a server is likeliest to answer:
    // an `initialize` naming the newest revision that has one. Every later
    // connection keeps to it, so that a refusal is read as that request's
    // answer, and not as a reason to try the other binding. One connection
    // for each revision: a server takes one `initialize` a connection. A
    // binding `options` gives is kept when that request has no answer.
    let newest = BY_INITIALIZE[BY_INITIALIZE.len() - 1];
    let (first, mut server, settled) = by_initialize(reach, newest).await;
    reach.binding = settled.or(reach.binding);
    let mut revisions = Vec::new();
    for revision in BY_INITIALIZE {
        if revision == newest {
            revisions.push(first.clone());
            continue;
        }
        let (row, said, _) = by_initialize(reach, revision).await;
        server = server.or(said);
        revisions.push(row);
    }
    let (unknown_revision, said, _) = by_initialize(reach, UNKNOWN_REVISION).await;
    server = server.or(said);
    let (modern, said, _) = by_discover(reach).await;
    server = server.or(said);
    revisions.push(modern);

    let initialize = revisions
        .iter()
        .any(|r| r.asked_with == method::INITIALIZE && r.seen == Seen::Result);
    let meta = revisions
        .iter()
        .any(|r| r.asked_with == method::SERVER_DISCOVER && r.spoken);
    let legacy = newest_legacy(&revisions);
    // Tools are listed, and errors asked for, under the newest revision it
    // speaks.
    let opening = if meta {
        Some(Opening::Modern)
    } else {
        legacy.clone().map(Opening::Legacy)
    };

    let sessioned = match (&reach.binding, &legacy) {
        (Some(Binding::Streamable), Some(revision)) => session(reach, revision).await,
        _ => Sessioned::default(),
    };
    let tools = match &opening {
        Some(opening) => list_tools(reach, opening).await,
        None => Tools {
            listed_under: None,
            seen: None,
            pages: 0,
            tools: Vec::new(),
            shared_names: Vec::new(),
            problems: Vec::new(),
        },
    };
    let errors = match &opening {
        Some(opening) => errors(reach, opening).await,
        None => Errors::default(),
    };

    let mut report = Report {
        format: REPORT_FORMAT,
        name: options.name.clone(),
        target: target.clone(),
        calls_tools: false,
        note: NOTE,
        server,
        revisions,
        unknown_revision,
        handshake: Handshake {
            initialize,
            meta,
            binding: settled.map(|binding| match binding {
                Binding::Streamable => "streamable",
                Binding::Sse => "sse",
            }),
            session: sessioned.session,
            without_session: sessioned.without,
            unknown_session: sessioned.unknown,
            end_session: sessioned.end,
            ended_session: sessioned.ended,
        },
        tools,
        errors,
        checks: Vec::new(),
    };
    report.checks = checks(&report);
    report
}

/// Who conform says it is, as a client.
pub(crate) fn client_info() -> Value {
    json!({ "name": "mcpdef-conform", "version": env!("CARGO_PKG_VERSION") })
}

fn initialize_params(revision: &str) -> Value {
    json!({ "protocolVersion": revision, "capabilities": {}, "clientInfo": client_info() })
}

/// Ask for `revision` with an `initialize` naming it, on a connection of its
/// own: what came of it, the `serverInfo` it gave, and the binding it was
/// reached by.
async fn by_initialize<D: Dial>(
    reach: Reach<'_, D>,
    revision: &str,
) -> (Revision, Option<Value>, Option<Binding>) {
    let mut row = Revision {
        revision: revision.to_string(),
        asked_with: method::INITIALIZE,
        spoken: false,
        seen: Seen::Silence,
        answered: None,
        supported: Vec::new(),
    };
    let mut probe = match reach.connect(Era::Legacy).await {
        Ok(probe) => probe,
        Err(seen) => {
            row.seen = seen;
            return (row, None, None);
        }
    };
    let asked = probe
        .ask(method::INITIALIZE, Some(initialize_params(revision)))
        .await;
    let binding = probe.binding();
    probe.close().await;
    row.answered = asked
        .result()
        .and_then(|result| result.get("protocolVersion"))
        .and_then(Value::as_str)
        .map(str::to_string);
    row.spoken = row.answered.as_deref() == Some(revision);
    row.supported = asked
        .reply
        .as_ref()
        .map(mcpdef_core::wire::advertised_versions)
        .unwrap_or_default();
    let said = asked
        .result()
        .and_then(|result| result.get("serverInfo"))
        .cloned();
    row.seen = asked.seen;
    (row, said, binding)
}

/// Ask for 2026-07-28 with `server/discover`, on a connection of its own.
async fn by_discover<D: Dial>(reach: Reach<'_, D>) -> (Revision, Option<Value>, Option<Binding>) {
    let mut row = Revision {
        revision: SPEC_2026_07_28.to_string(),
        asked_with: method::SERVER_DISCOVER,
        spoken: false,
        seen: Seen::Silence,
        answered: None,
        supported: Vec::new(),
    };
    let mut probe = match reach.connect(Era::Modern).await {
        Ok(probe) => probe,
        Err(seen) => {
            row.seen = seen;
            return (row, None, None);
        }
    };
    let asked = probe.ask(method::SERVER_DISCOVER, None).await;
    let binding = probe.binding();
    probe.close().await;
    row.supported = asked
        .reply
        .as_ref()
        .map(mcpdef_core::wire::advertised_versions)
        .unwrap_or_default();
    // A result is an answer under 2026-07-28's own `_meta`, unless what it
    // lists leaves that revision out.
    row.spoken = asked.seen == Seen::Result
        && (row.supported.is_empty() || row.supported.iter().any(|v| v == SPEC_2026_07_28));
    let said = asked.result().and_then(|result| {
        result
            .get("serverInfo")
            .or_else(|| result.get("_meta")?.get(meta_key::SERVER_INFO))
            .cloned()
    });
    row.seen = asked.seen;
    (row, said, binding)
}

/// The newest revision it speaks by `initialize`; or, when it named none it
/// was asked for, the one it answered the newest with.
fn newest_legacy(revisions: &[Revision]) -> Option<String> {
    let by_initialize = || {
        revisions
            .iter()
            .filter(|r| r.asked_with == method::INITIALIZE)
    };
    by_initialize()
        .filter(|r| r.spoken)
        .map(|r| r.revision.clone())
        .next_back()
        .or_else(|| {
            by_initialize()
                .filter(|r| r.seen == Seen::Result)
                .filter_map(|r| r.answered.clone())
                .next_back()
        })
}

/// A connection, opened as `opening` says: for a revision `initialize` names,
/// once it is answered and told `notifications/initialized`.
async fn open<D: Dial>(reach: Reach<'_, D>, opening: &Opening) -> Result<Probe, Seen> {
    let Opening::Legacy(revision) = opening else {
        return reach.connect(Era::Modern).await;
    };
    let mut probe = reach.connect(Era::Legacy).await?;
    let asked = probe
        .ask(method::INITIALIZE, Some(initialize_params(revision)))
        .await;
    let told = match asked.seen {
        Seen::Result => probe.tell(method::INITIALIZED).await,
        seen => Err(seen),
    };
    match told {
        Ok(()) => Ok(probe),
        Err(seen) => {
            probe.close().await;
            Err(seen)
        }
    }
}

/// What the session probe found: as [`Handshake`]'s members of the same
/// names have it.
#[derive(Default)]
struct Sessioned {
    session: Option<&'static str>,
    without: Option<Seen>,
    unknown: Option<Seen>,
    end: Option<Seen>,
    ended: Option<Seen>,
}

/// Over Streamable HTTP, once an `initialize` naming `revision` is answered:
/// what it requires of the session it gave, what it did with a request
/// without it, and with one under a session it never gave; and then what it
/// did with the `DELETE` that ends the session it gave, and once it took it,
/// with a request under that session.
async fn session<D: Dial>(reach: Reach<'_, D>, revision: &str) -> Sessioned {
    let Ok(mut probe) = open(reach, &Opening::Legacy(revision.to_string())).await else {
        return Sessioned::default();
    };
    if probe.binding() != Some(Binding::Streamable) {
        probe.close().await;
        return Sessioned::default();
    }
    let Some(given) = probe.http().and_then(HttpClient::session_id) else {
        probe.close().await;
        return Sessioned {
            session: Some("none"),
            ..Sessioned::default()
        };
    };
    probe.set_session(None);
    let without = probe.ask(method::PING, None).await.seen;
    let session = match &without {
        Seen::Result => "optional",
        Seen::Error { .. } | Seen::Refused { .. } => "required",
        Seen::Accepted { .. } | Seen::Silence | Seen::Failed { .. } => "unclear",
    };
    probe.set_session(Some(UNKNOWN_SESSION));
    let unknown = probe.ask(method::PING, None).await.seen;
    probe.set_session(Some(&given));
    let end = probe.end_session().await;
    let ended = match &end {
        Some(Seen::Accepted { .. }) => {
            probe.set_session(Some(&given));
            let ended = probe.ask(method::PING, None).await.seen;
            // Ended once: closing the connection ends it no more.
            probe.set_session(None);
            Some(ended)
        }
        _ => None,
    };
    probe.close().await;
    Sessioned {
        session: Some(session),
        without: Some(without),
        unknown: Some(unknown),
        end,
        ended,
    }
}

/// Every page of `tools/list`, under `opening`, each tool examined.
async fn list_tools<D: Dial>(reach: Reach<'_, D>, opening: &Opening) -> Tools {
    let mut tools = Tools {
        listed_under: Some(opening.revision().to_string()),
        seen: None,
        pages: 0,
        tools: Vec::new(),
        shared_names: Vec::new(),
        problems: Vec::new(),
    };
    let mut probe = match open(reach, opening).await {
        Ok(probe) => probe,
        Err(seen) => {
            tools.seen = Some(seen);
            return tools;
        }
    };
    let mut cursors: Vec<String> = Vec::new();
    let seen = loop {
        let params = cursors.last().map(|cursor| json!({ "cursor": cursor }));
        let asked = probe.ask(method::TOOLS_LIST, params).await;
        let Some(result) = asked.result() else {
            break asked.seen;
        };
        tools.pages += 1;
        let page = tools.pages;
        match result.get("tools").and_then(Value::as_array) {
            Some(listed) => tools.tools.extend(listed.iter().map(tools::examine)),
            None => tools
                .problems
                .push(format!("page {page}: no `tools` array")),
        }
        match result.get("nextCursor").and_then(Value::as_str) {
            None => break Seen::Result,
            Some(next) if cursors.iter().any(|cursor| cursor == next) => {
                tools.problems.push(format!(
                    "page {page}: its `nextCursor` was given before, so the listing stops there"
                ));
                break Seen::Result;
            }
            Some(_) if page >= MOST_PAGES => {
                tools.problems.push(format!(
                    "more than {MOST_PAGES} pages, so the listing stops there"
                ));
                break Seen::Result;
            }
            Some(next) => cursors.push(next.to_string()),
        }
    };
    probe.close().await;
    tools.seen = Some(seen);
    tools.shared_names = tools::shared_names(&tools.tools);
    tools
}

/// What it answers a method it does not have, a malformed request, and a
/// request it serves after both, under `opening`. The malformed request,
/// and the one after, are for a method each revision has a server answer:
/// `ping`, and from 2026-07-28 on, `server/discover`.
async fn errors<D: Dial>(reach: Reach<'_, D>, opening: &Opening) -> Errors {
    let served = match opening {
        Opening::Legacy(_) => method::PING,
        Opening::Modern => method::SERVER_DISCOVER,
    };
    let mut probe = match open(reach, opening).await {
        Ok(probe) => probe,
        Err(seen) => {
            return Errors {
                unknown_method: Some(seen),
                ..Errors::default()
            }
        }
    };
    let unknown_method = probe.ask(UNKNOWN_METHOD, None).await.seen;
    let malformed = probe.ask_malformed(served).await.seen;
    let still_serving = probe.ask(served, None).await.seen;
    probe.close().await;
    Errors {
        unknown_method: Some(unknown_method),
        malformed: Some(malformed),
        still_serving: Some(still_serving),
    }
}

/// Whether the server answered: a result, an error, or an HTTP refusal.
fn answered(seen: &Seen) -> bool {
    matches!(
        seen,
        Seen::Result | Seen::Error { .. } | Seen::Refused { .. }
    )
}

/// What it did, in words, after "it".
fn did(seen: &Seen) -> String {
    seen.to_string()
}

/// `n` of `thing`, with an `s` past one.
fn counted(n: usize, thing: &str) -> String {
    match n {
        1 => format!("1 {thing}"),
        n => format!("{n} {thing}s"),
    }
}

/// The refusal of `initialize` only a 2026-07-28 server gives.
fn refused_as_modern(seen: &Seen) -> bool {
    matches!(
        seen.code(),
        Some(
            error_code::METHOD_NOT_FOUND
                | error_code::HEADER_MISMATCH
                | error_code::UNSUPPORTED_PROTOCOL_VERSION
        )
    )
}

/// The first [`NAMED`] of `names`, and how many more there are.
fn listed(names: &[String]) -> String {
    let mut words = names
        .iter()
        .take(NAMED)
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > NAMED {
        words.push_str(&format!(" and {} more", names.len() - NAMED));
    }
    words
}

/// The checks `pattern` names, in the order a report makes them: one, by its
/// id, or each of a group, by the group and `.*`, as `tools.*` names each
/// check of its tools. None when it names no check.
pub fn named(pattern: &str) -> Vec<&'static str> {
    CHECKS
        .into_iter()
        .filter(|id| match pattern.strip_suffix(".*") {
            Some(group) => id.split_once('.').is_some_and(|(of, _)| of == group),
            None => *id == pattern,
        })
        .collect()
}

/// `text` with each control character written as its escape: what a server
/// sent cannot end a line, or move a terminal's cursor.
fn plain(text: &str) -> String {
    text.chars()
        .map(|c| match c.is_control() {
            true => c.escape_default().to_string(),
            false => c.to_string(),
        })
        .collect()
}

/// Who a `serverInfo` says the server is: its name and its version, where
/// it gives them as strings, and otherwise all it says.
fn who(server: &Value) -> String {
    let said = |key: &str| server.get(key).and_then(Value::as_str);
    match (said("name"), said("version")) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (Some(name), None) => name.to_string(),
        _ => server.to_string(),
    }
}

/// Each check, from what was found.
fn checks(report: &Report) -> Vec<Check> {
    let mut out = Vec::new();
    let mut check = |id: &str, status: Status, detail: String| {
        out.push(Check {
            id: id.to_string(),
            status,
            detail,
        })
    };

    for row in &report.revisions {
        let (status, detail) = revision(row);
        check(&format!("revision.{}", row.revision), status, detail);
    }
    let (status, detail) = unknown_revision(&report.unknown_revision, &report.revisions);
    check("revision.unknown", status, detail);

    let handshake = &report.handshake;
    let (status, detail) = match &handshake.unknown_session {
        Some(Seen::Refused { status: 404 }) => (
            Status::Pass,
            "a request under a session it never gave was refused with HTTP 404".to_string(),
        ),
        Some(seen) => (
            Status::Warn,
            format!(
                "under a session it never gave, it {}, where HTTP 404 says it has no such session",
                did(seen)
            ),
        ),
        None => no_session(handshake),
    };
    check("session.unknown", status, detail);
    let (status, detail) = session_end(handshake);
    check("session.end", status, detail);

    tool_checks(&report.tools, &mut check);
    error_checks(&report.errors, &mut check);
    out
}

/// Why a check of the session it gives was not made.
fn no_session(handshake: &Handshake) -> (Status, String) {
    match handshake.session {
        Some("none") => (Status::Skip, "it gives no session".to_string()),
        _ => (
            Status::Skip,
            "only a Streamable HTTP server that takes `initialize` gives a session".to_string(),
        ),
    }
}

/// What came of the `DELETE` that ends the session it gave. It may refuse
/// one with a `405`, to say it lets no client end a session; once it takes
/// one, the session is ended, and a request under it is refused with a `404`.
fn session_end(handshake: &Handshake) -> (Status, String) {
    let deleted = "a `DELETE` under the session it gave";
    match (&handshake.end_session, &handshake.ended_session) {
        (Some(Seen::Accepted { status }), Some(Seen::Refused { status: 404 })) => (
            Status::Pass,
            format!(
                "{deleted} was taken with HTTP {status}, and a request under it after was \
                 refused with HTTP 404"
            ),
        ),
        (Some(Seen::Accepted { status }), Some(Seen::Result)) => (
            Status::Fail,
            format!(
                "{deleted} was taken with HTTP {status}, and a request under it after was \
                 served: the session did not end"
            ),
        ),
        (Some(Seen::Accepted { status }), Some(seen)) => (
            Status::Warn,
            format!(
                "{deleted} was taken with HTTP {status}, and under it after, it {}, where HTTP \
                 404 says it has no such session",
                did(seen)
            ),
        ),
        (Some(Seen::Refused { status: 405 }), _) => (
            Status::Info,
            format!("{deleted} was refused with HTTP 405: it lets no client end its session"),
        ),
        (Some(seen), _) => (
            Status::Warn,
            format!(
                "{deleted}: it {}, where it is to end the session, or refuse with HTTP 405",
                did(seen)
            ),
        ),
        (None, _) => no_session(handshake),
    }
}

/// A revision asked for.
fn revision(row: &Revision) -> (Status, String) {
    let asked = format!("asked for {} with `{}`", row.revision, row.asked_with);
    if row.spoken {
        return (Status::Pass, format!("it speaks {}", row.revision));
    }
    match (&row.seen, &row.answered) {
        (Seen::Result, Some(answered)) => (
            Status::Info,
            format!("{asked}, it answered with {answered}"),
        ),
        (Seen::Result, None) if row.asked_with == method::INITIALIZE => (
            Status::Fail,
            format!("{asked}, its result names no `protocolVersion`"),
        ),
        (Seen::Result, None) => (
            Status::Info,
            format!("{asked}, it lists {}", listed(&row.supported)),
        ),
        (seen, _) if row.asked_with == method::INITIALIZE && refused_as_modern(seen) => (
            Status::Info,
            format!(
                "{asked}, it {}, as only a 2026-07-28 server does",
                did(seen)
            ),
        ),
        (seen @ (Seen::Error { .. } | Seen::Refused { .. }), _) => {
            (Status::Info, format!("{asked}, it {}", did(seen)))
        }
        (seen, _) => (Status::Fail, format!("{asked}, it {}", did(seen))),
    }
}

/// What it answered an `initialize` naming [`UNKNOWN_REVISION`].
fn unknown_revision(row: &Revision, revisions: &[Revision]) -> (Status, String) {
    let asked = format!("asked for {UNKNOWN_REVISION}, which no server speaks");
    let speaks = |answered: &str| {
        revisions
            .iter()
            .any(|r| r.spoken && r.asked_with == method::INITIALIZE && r.revision == answered)
    };
    match (&row.seen, &row.answered) {
        (Seen::Result, Some(answered)) if speaks(answered) => (
            Status::Pass,
            format!("{asked}, it answered with {answered}, which it speaks"),
        ),
        (Seen::Result, Some(answered)) => (
            Status::Warn,
            format!(
                "{asked}, it answered with {answered}, which it did not take when asked for it"
            ),
        ),
        (Seen::Result, None) => (
            Status::Fail,
            format!("{asked}, its result names no `protocolVersion`"),
        ),
        (seen, _) if refused_as_modern(seen) => {
            (Status::Skip, "it takes no `initialize`".to_string())
        }
        (seen, _) => (
            Status::Fail,
            format!(
                "{asked}, it {}, where it is to answer with a revision it speaks",
                did(seen)
            ),
        ),
    }
}

/// The checks of its tools.
fn tool_checks(tools: &Tools, check: &mut impl FnMut(&str, Status, String)) {
    let Some(under) = &tools.listed_under else {
        for id in [
            "tools.list",
            "tools.unique",
            "tools.names",
            "tools.descriptions",
            "tools.schemas",
            "tools.annotations",
        ] {
            check(
                id,
                Status::Skip,
                "there is no revision it speaks to list them under".to_string(),
            );
        }
        return;
    };
    let count = tools.tools.len();
    match &tools.seen {
        Some(Seen::Result) if tools.problems.is_empty() => check(
            "tools.list",
            Status::Pass,
            format!(
                "{} in {}, under {under}",
                counted(count, "tool"),
                counted(tools.pages, "page")
            ),
        ),
        Some(Seen::Result) => check(
            "tools.list",
            Status::Warn,
            format!(
                "{}, under {under}: {}",
                counted(count, "tool"),
                tools.problems.join("; ")
            ),
        ),
        Some(seen) => check(
            "tools.list",
            Status::Fail,
            format!(
                "asked for page {} under {under}, it {}",
                tools.pages + 1,
                did(seen)
            ),
        ),
        None => check(
            "tools.list",
            Status::Fail,
            format!("not asked under {under}"),
        ),
    }

    // What follows judges the tools listed. With no page there are none, and
    // a check of none would pass; with some pages and not the rest, it judges
    // those, and says so.
    const OF_TOOLS: [&str; 5] = [
        "tools.unique",
        "tools.names",
        "tools.descriptions",
        "tools.schemas",
        "tools.annotations",
    ];
    if tools.pages == 0 {
        for id in OF_TOOLS {
            check(
                id,
                Status::Skip,
                "no page of `tools/list` came, so there are no tools to check".to_string(),
            );
        }
        return;
    }
    let partly = (tools.seen.as_ref() != Some(&Seen::Result)).then(|| {
        format!(
            " (of the {} on the {} that came)",
            counted(count, "tool"),
            counted(tools.pages, "page")
        )
    });
    let outer = check;
    let check = &mut |id: &str, status: Status, detail: String| match &partly {
        Some(partly) => outer(id, status, format!("{detail}{partly}")),
        None => outer(id, status, detail),
    };

    let names = |keep: &dyn Fn(&Tool) -> bool| -> Vec<String> {
        tools
            .tools
            .iter()
            .filter(|tool| keep(tool))
            .map(|tool| tool.name.clone().unwrap_or_else(|| "(no name)".to_string()))
            .collect()
    };

    if tools.shared_names.is_empty() {
        check(
            "tools.unique",
            Status::Pass,
            format!("{}, none twice", counted(count, "name")),
        );
    } else {
        check(
            "tools.unique",
            Status::Fail,
            format!(
                "more than one tool is named {}",
                listed(&tools.shared_names)
            ),
        );
    }

    let nameless = names(&|tool| tool.name.is_none());
    let outside = names(&|tool| tool.name.is_some() && !tool.name_allowed);
    if !nameless.is_empty() {
        check(
            "tools.names",
            Status::Fail,
            format!("{} with no name", counted(nameless.len(), "tool")),
        );
    } else if under.as_str() < NAMES_SINCE {
        check(
            "tools.names",
            Status::Skip,
            format!("{under} sets no charset for a name; {NAMES_SINCE} does"),
        );
    } else if outside.is_empty() {
        check(
            "tools.names",
            Status::Pass,
            "each name is 1 to 128 of letters, digits, `_`, `-` and `.`".to_string(),
        );
    } else {
        check(
            "tools.names",
            Status::Warn,
            format!(
                "{} outside 1 to 128 of letters, digits, `_`, `-` and `.`",
                listed(&outside)
            ),
        );
    }

    let undescribed = names(&|tool| !tool.described);
    if undescribed.is_empty() {
        check(
            "tools.descriptions",
            Status::Pass,
            "each tool has a description".to_string(),
        );
    } else {
        check(
            "tools.descriptions",
            Status::Warn,
            format!("{} with no description", listed(&undescribed)),
        );
    }

    let flawed = |prefix: &str| -> Vec<String> {
        tools
            .tools
            .iter()
            .filter_map(|tool| {
                let problem = tool.problems.iter().find(|p| p.starts_with(prefix))?;
                let name = tool.name.as_deref().unwrap_or("(no name)");
                Some(format!("{name}: {problem}"))
            })
            .collect()
    };
    let mut schemas = flawed("inputSchema");
    schemas.extend(flawed("outputSchema"));
    if schemas.is_empty() {
        check(
            "tools.schemas",
            Status::Pass,
            "each schema is a JSON Schema object whose `type` is \"object\"".to_string(),
        );
    } else {
        check(
            "tools.schemas",
            Status::Fail,
            format!(
                "{} with problems: {}",
                counted(schemas.len(), "schema"),
                schemas.join("; ")
            ),
        );
    }

    let annotations = flawed("annotations");
    if annotations.is_empty() {
        check(
            "tools.annotations",
            Status::Pass,
            "each annotation is a claim it can make, recorded, not tested".to_string(),
        );
    } else {
        check("tools.annotations", Status::Warn, annotations.join("; "));
    }
}

/// The checks of its error discipline.
fn error_checks(errors: &Errors, check: &mut impl FnMut(&str, Status, String)) {
    let unasked = "not asked: there is no revision it speaks to ask it under".to_string();

    let (status, detail) = match &errors.unknown_method {
        None => (Status::Skip, unasked.clone()),
        Some(seen) if seen.code() == Some(error_code::METHOD_NOT_FOUND) => (
            Status::Pass,
            "a method it does not have was refused with -32601, method not found".to_string(),
        ),
        Some(seen @ (Seen::Error { .. } | Seen::Refused { .. })) => (
            Status::Warn,
            format!(
                "asked for a method it does not have, it {}, where JSON-RPC has -32601",
                did(seen)
            ),
        ),
        Some(seen) => (
            Status::Fail,
            format!(
                "asked for a method it does not have, it {}, where JSON-RPC has -32601",
                did(seen)
            ),
        ),
    };
    check("errors.unknown-method", status, detail);

    let malformed = "a request whose `jsonrpc` is \"1.0\", all else as its revision has it";
    let (status, detail) = match &errors.malformed {
        None => (Status::Skip, unasked.clone()),
        Some(seen @ Seen::Error { .. }) => (Status::Pass, format!("{malformed}: it {}", did(seen))),
        Some(seen @ Seen::Refused { status }) if (400..500).contains(status) => {
            (Status::Pass, format!("{malformed}: it {}", did(seen)))
        }
        Some(seen @ (Seen::Result | Seen::Silence)) => (
            Status::Warn,
            format!(
                "{malformed}: it {}, where JSON-RPC 2.0 has an Invalid Request error, -32600",
                did(seen)
            ),
        ),
        Some(seen) => (Status::Fail, format!("{malformed}: it {}", did(seen))),
    };
    check("errors.malformed", status, detail);

    let (status, detail) = match &errors.still_serving {
        None => (Status::Skip, unasked),
        Some(Seen::Result) => (Status::Pass, "it served a request after both".to_string()),
        Some(seen) => (
            Status::Fail,
            format!(
                "asked for a request it serves, after both, it {}",
                did(seen)
            ),
        ),
    };
    check("errors.still-serving", status, detail);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The report of a server whose command could not be started: no
    /// request reached it.
    async fn unstarted() -> Report {
        let target = Target::Stdio {
            command: vec!["/nonexistent/mcpdef-conform-server".to_string()],
        };
        let options = Options {
            timeout: Duration::from_secs(1),
            ..Options::default()
        };
        run(&target, &options).await
    }

    fn ids(checks: &[&Check]) -> Vec<String> {
        checks.iter().map(|c| c.id.clone()).collect()
    }

    #[tokio::test]
    async fn every_report_makes_every_check_in_order() {
        let report = unstarted().await;
        assert!(!report.reached());
        let made: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(made, CHECKS);
    }

    #[test]
    fn a_pattern_names_one_check_or_each_of_a_group() {
        assert_eq!(named("session.end"), ["session.end"]);
        assert_eq!(named("session.*"), ["session.unknown", "session.end"]);
        assert_eq!(
            named("errors.*"),
            [
                "errors.unknown-method",
                "errors.malformed",
                "errors.still-serving"
            ]
        );
        assert_eq!(named("tools.*").len(), 6);
        assert_eq!(named("revision.*").len(), 6);
        let grouped: Vec<&str> = ["revision.*", "session.*", "tools.*", "errors.*"]
            .into_iter()
            .flat_map(named)
            .collect();
        assert_eq!(grouped, CHECKS);
        for none in [
            "",
            "*",
            ".*",
            "tools",
            "tools.",
            "tool.*",
            "tools.list.*",
            "Tools.list",
            "revision.2099-01-01",
        ] {
            assert!(named(none).is_empty(), "{none:?}");
        }
    }

    /// A required check is met by a pass alone: one that warns, fails, only
    /// says or was not made is not. What is unmet comes in the order the
    /// report makes the checks.
    #[tokio::test]
    async fn a_required_check_is_met_by_a_pass_alone() {
        let mut report = unstarted().await;
        let required = ["tools.list", "revision.2025-11-25", "session.end"];
        assert_eq!(
            ids(&report.unmet(&required)),
            ["revision.2025-11-25", "session.end", "tools.list"]
        );
        assert!(report.unmet(&[]).is_empty());
        for status in [
            Status::Pass,
            Status::Warn,
            Status::Fail,
            Status::Info,
            Status::Skip,
        ] {
            for check in &mut report.checks {
                check.status = status;
            }
            assert_eq!(
                report.unmet(&required).len(),
                if status == Status::Pass { 0 } else { 3 },
                "{status}"
            );
        }
    }

    /// The report for people: a line for what was probed, what it calls the
    /// server, and what the server says it is, how it opens and its tools;
    /// then a line for each check, its status first; then the tally. What a
    /// server sent is shown with its control characters escaped.
    #[tokio::test]
    async fn the_report_for_people_has_a_line_for_each_check() {
        let mut report = unstarted().await;
        report.name = Some("files".to_string());
        report.server = Some(json!({ "name": "evil\u{1b}[2J", "version": "1.0" }));
        report.checks[0].detail = "two\nlines".to_string();
        let shown = report.to_string();
        assert!(!shown.contains('\u{1b}'), "{shown}");
        let lines: Vec<&str> = shown.lines().collect();
        assert_eq!(
            lines[..6],
            [
                "target     stdio: /nonexistent/mcpdef-conform-server",
                "name       files",
                "server     evil\\u{1b}[2J 1.0",
                "handshake  initialize: no, meta: no",
                "tools      not listed: there is no revision it speaks to list them under",
                "",
            ]
        );
        assert_eq!(lines[6], "fail  revision.2024-11-05    two\\nlines");
        for (line, check) in lines[6..].iter().zip(&report.checks) {
            assert!(
                line.starts_with(&format!("{}  {:<21}  ", check.status, check.id)),
                "{line:?}"
            );
        }
        assert_eq!(
            lines[6 + CHECKS.len()..],
            [
                "",
                "17 checks: 0 pass, 0 warn, 6 fail, 0 info, 11 skip",
                NOTE
            ]
        );
    }

    #[test]
    fn a_server_is_said_by_its_name_and_version() {
        assert_eq!(who(&json!({ "name": "files", "version": "2" })), "files 2");
        assert_eq!(who(&json!({ "name": "files" })), "files");
        assert_eq!(who(&json!({ "version": 2 })), r#"{"version":2}"#);
    }
}
