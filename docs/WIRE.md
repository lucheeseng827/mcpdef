# Wire models — what MCPdef speaks

MCP has two eras. MCPdef fronts both, and this page says exactly what each gets,
so nobody has to read the source to find out.

| Era | Revisions | Shape |
|---|---|---|
| **Legacy** | `2025-11-25` and earlier | An `initialize` handshake establishes a session; later requests inherit version, identity and capabilities from it |
| **Modern** | `2026-07-28` | No handshake and no session. Every request carries its own version, identity and capabilities in `params._meta`, and on HTTP mirrors its routing facts into headers |

The terms are the specification's own
([Versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning#terminology)).

## Status

**Downstream, MCPdef serves whichever eras you ask for.** `[gateway] wire` takes
`legacy` (the default), `dual`, or `modern`:

```toml
[gateway]
wire = "dual"   # serve 2025-11-25 and 2026-07-28 on the one endpoint
```

The default is `legacy`, so upgrading MCPdef never changes what an existing
deployment accepts. For an in-path enforcer, a surprise in what the wire takes is
a surprise in what gets governed.

On `dual` or `modern`, a request's era is read off the message — modern `_meta`
means modern, `initialize` means legacy — and a modern request gets the full
treatment: the mirrored headers are reconciled with the body before anything
routes, an unserved revision is refused with `-32022` naming what *is* served, and
`server/discover` answers with the same list. **The governance path is identical
either way**: the allowlist, the argument policy, the tool-definition pin, the
rate limit and the ledger do not know which wire carried the call.

Two things MCPdef already did turn out to be what `2026-07-28` requires of a
modern-only server, because the listener was built stateless from the start:

- a client `Mcp-Session-Id` is ignored, never minted or echoed;
- `GET` on the MCP endpoint returns `405 Method Not Allowed`.

A request for a method MCPdef does not serve is refused with `404` and
`-32601`, as the revision requires, so the body tells it from a server with no
MCP endpoint there. On the legacy wire it is the same error with `200`.

**The lists MCPdef answers itself carry caching hints**, because the revision
requires them
([Caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)):

> Servers MUST include caching hints on results with `resultType: "complete"`
> returned by the following operations: `server/discover`, `tools/list`,
> `prompts/list`, `resources/list`, `resources/templates/list`, `resources/read`.

MCPdef answers all six itself. `server/discover` always carries the hints,
because it has no legacy form. A `tools/list`, `prompts/list`, `resources/list`,
`resources/templates/list` or `resources/read` sent on the modern wire carries
them along with the `resultType` every modern result must have
([Result Responses](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#result-responses)).
A legacy one is answered exactly as before, because `2025-11-25` defines none of
the three:

| Request | `tools/list` result |
|---|---|
| modern | `{ "resultType": "complete", "tools": [ … ], "ttlMs": 0, "cacheScope": "private" }` |
| legacy | `{ "tools": [ … ] }` |

`ttlMs: 0` meets the requirement without promising a lifetime. In the revision's
words, "If `ttlMs` is `0`, the response **SHOULD** be considered immediately
stale." A gateway cannot promise a lifetime. Its tool surface moves when a pin
drifts, a description trips the injection scanner or an upstream goes away, and a
client still holding a list MCPdef no longer offers would be acting on a surface
that is gone.

`cacheScope` is `"private"` because what is offered is governance state, and
filtering it per caller is planned. A `"public"` list could then reach another
caller through a shared cache. `"private"` is never wrong about privacy, and at
`ttlMs: 0` a shared cache has no fresh hits to lose.

**Every result a 2026-07-28 client gets says what it is**, as the revision
requires of each, not only the lists'. A result relayed from a `2025-11-25`
server, which has never heard of the field, and one MCPdef writes itself, such
as a tool error for a denial, a blocked result or a timeout, go out with
`resultType: "complete"`. A result that names its type, an interim
`input_required` among them, keeps it. A legacy client's results are as
`2025-11-25` defines them.

**A stdio client is told when the tools change.** Over stdio, `initialize` is
answered with `capabilities.tools.listChanged: true`. Once the client sends
`notifications/initialized`, MCPdef sends it
`notifications/tools/list_changed` each time what `tools/list` shows changes:

- an upstream said its tools changed, and MCPdef listed them again;
- a reload changed an allowlist, a prefix or the servers;
- an upstream that started again lists other tools.

A burst of word from an upstream is one re-list, and so one notification. A
client that has not yet said it is initialized is told nothing: its first
`tools/list` shows the change anyway.

**A 2025-11-25 HTTP client is told nothing of changes.** It has no stream to
be told on: `GET` is `405`, and a `tools/call` answered as a stream carries
that call's own messages alone. So its `initialize` offers no `listChanged`,
and it sees a change on its next `tools/list`.

**A 2026-07-28 client asks to be told, on either transport, with
`subscriptions/listen`.** `server/discover` offers `listChanged` on each list it
offers, and `resources.subscribe` while some server whose allowlist shows
resources tells of one changing, as below. The request's answer is the
stream: an SSE answer over HTTP, lines on stdout over stdio, where a client's
streams share stdout with everything else. The request's id names the
subscription, and each message on the stream names it:

| Message | Where the subscription id is |
|---|---|
| The acknowledgement, and each word of a change | `params._meta["io.modelcontextprotocol/subscriptionId"]` |
| The completion result | `result._meta["io.modelcontextprotocol/subscriptionId"]`, and the result's own `id` |
| Over stdio, the `notifications/cancelled` after it | `params.requestId`, with no `_meta` |

- The request's `notifications` filter is required, as the revision has it;
  `{}` asks for nothing. A listen without one, or with one that does not
  read, is refused, `-32602`.
- It opens with `notifications/subscriptions/acknowledged`, naming what of the
  client's `notifications` filter MCPdef honours: `toolsListChanged`, and
  `promptsListChanged` and `resourcesListChanged` when some server's
  allowlist shows prompts or resources. Of the resources it names
  (`resourceSubscriptions`), at most 256, it honours each one that meets all
  of these:
  - it reads as a URI, as a `resources/read`'s does;
  - it routes to a server whose allowlist takes it;
  - the policy rules and RBAC let its caller read it there, as they judge a
    read, without its rate limit;
  - that server says it tells of a resource changing
    (`capabilities.resources.subscribe`).

  The acknowledgement names those, as the client wrote them, and leaves the
  rest out. Of two spellings of one URI, it names the first. Each one the
  rules refuse is recorded under its server, as a refused read is, with at
  most 2048 bytes of its URI. A listen that names more than 256 is refused,
  `-32602`.
- A resource a stream holds is subscribed upstream once, however many
  streams hold it. A 2025-11-25 server gets `resources/subscribe` on its
  connection as the first stream holds it, and `resources/unsubscribe` once
  the last lets go.
  - A 2026-07-28 server is asked on a `subscriptions/listen` of MCPdef's own,
    naming each resource held there. As that changes, a listen naming the new
    set opens, and the one before it is let go of once the new one is
    acknowledged: a resource both name is not unheard meanwhile. A listen
    the server ends is opened again: at once if it lasted 5 s, and otherwise
    after a wait that starts at 1 s and doubles to a minute. A resource its
    acknowledgement leaves out is asked for again on a new listen after such
    a wait. One that answers a listen `-32601` is not asked again on that
    connection.
  - A server's new connection, after a restart or a reload that opens it
    again, is asked for each resource held on it again.
  - A subscription the server refuses, or does not answer within
    `upstream_timeout_ms` (30 s if unset), is asked for again after a wait
    that starts at 1 s and doubles to a minute. The resource stays held
    meanwhile. One left unanswered puts off those not yet asked to the same
    time, so a server that answers none costs one timeout a round.
  - Once a resource is subscribed, or a listen honours it, on a new
    connection, after a subscription that failed, or after a listen that
    ended or left it out, each stream that holds it is told it may have
    changed: what the server said before then went unheard.
- The stream carries `notifications/resources/updated`, naming the resource
  as the client wrote it, each time its server says it changed, and once for
  a burst. It is told only while its caller may still read it there. A
  reload that takes it from them, or moves it to another server, stops it on
  the streams already open; a stream opened after holds it anew. A
  2025-11-25 server tells of a change on stdio, or on its `GET` stream, which
  MCPdef keeps open for it. Each time that stream opens, each resource held
  on the server counts as changed: what the server said while it was closed
  went nowhere. One that answers the `GET` with `405` can only tell of a
  change in an answer. A 2026-07-28 server tells of it on MCPdef's listen.
- It carries `notifications/tools/list_changed`,
  `notifications/prompts/list_changed` and
  `notifications/resources/list_changed`, each only on a stream that asked for
  it, and once for a burst of changes. The tools' goes out when what
  `tools/list` shows changes, as above. MCPdef gathers prompts and resources
  from the servers when asked, rather than holding them, so their word goes
  out when they may have changed: a server whose allowlist shows some says its
  list changed, a reload changes what an allowlist shows or the servers, or
  such a server goes down or starts again. That a server went down is told
  as it goes, whether MCPdef keeps it running or not, and while it is being
  opened again too. Word a server sends on a connection a reload has since
  replaced is not passed on, and its word of prompts or resources goes on at
  once, even while MCPdef lists its tools again.
- A reload keeps every stream open. A stream whose caller came with a client
  key the reload no longer issues, or takes a role from, is ended.
- Over HTTP, a comment goes out after every 15 s of quiet, so that a proxy does
  not take the stream for dead. A client whose `Accept` cannot take
  `text/event-stream` is refused, `406` and `-32600`. A stream holds no place
  under `[gateway] max_inflight`, nor among stdio's running requests.
- Over stdio, one word of a change waits to be written for each stream at a
  time, and at most 64 lines of a client's streams wait together. A client
  that stops reading is told of what changed meanwhile once it reads again,
  once for each list, and costs no more than those lines while it does not,
  however many streams it opens and cancels. A stream whose client can no
  longer be written to closes.
- A client ends a stream by closing it over HTTP, or over stdio with
  `notifications/cancelled` naming it, and is sent nothing more. MCPdef ends a
  stream with the request's completion result (`"resultType": "complete"`).
  Over stdio it then sends the `notifications/cancelled` with which the
  revision has a server say it tore a stream down. MCPdef ends its streams
  when it stops (`SIGTERM` or `SIGINT`), when a stdio client's input ends, and
  when a reload takes a caller's key away. What had changed by then is told
  before the completion result, and nothing after: word that keeps coming
  does not hold the end back. For a stream whose key was taken away, "by
  then" is the moment it was. Word of each list it asked about takes its
  turn, so a list that changes all the time does not hold back word of
  another.
- At most `[gateway] max_subscriptions` streams are open at once, every
  client's together: 256 unless it says otherwise. Past that, a listen is
  refused with `-32000`, by the cap in force as it comes. So is one whose
  client key a reload took away, or took a role from, as it came. Each stream open is recorded as a
  `subscriptions/listen` request under the server `(gateway)`, and so is each
  refusal, the `406` included.
- A 2025-11-25 client's `subscriptions/listen` is refused, `-32601`, as
  before: the method is the newer revision's.

**Upstream, MCPdef hears `notifications/tools/list_changed`** from:

- a stdio server;
- a 2024-11-05 SSE bridge, on its stream;
- a Streamable HTTP server, in its answer to a request;
- a 2025-11-25 Streamable HTTP server, on its standalone `GET` stream;
- a 2026-07-28 server, over HTTP or stdio, on a `subscriptions/listen`
  stream.

It hears `notifications/prompts/list_changed` and
`notifications/resources/list_changed` in the same places, and tells listen
streams of them.

**MCPdef keeps an upstream's own stream open** when the upstream says, as it
opens, that it tells of a change to a list: `listChanged` on its `tools`,
`prompts` or `resources`. A 2025-11-25 server's `GET` stream is kept open,
too, for one that says it tells of a resource it was asked to watch
(`resources.subscribe`): it says so there.

- To a 2025-11-25 Streamable HTTP server, MCPdef sends the standalone `GET` of
  its endpoint, under the session and revision its `initialize` settled. A
  `405` says the server offers none, and MCPdef does not ask again. A request
  the server sends on the stream is answered as one in an answer is: a `ping`
  at once, any other off the stream, which goes on being read while it waits
  (see below). The POST of an answer is given up after 5 s, so that it cannot
  hold up the stream, and a `404` to a `ping`'s says the session is gone, so
  the connection is down.
- To a 2026-07-28 server, over HTTP or stdio, MCPdef sends a
  `subscriptions/listen` asking for each list the server tells of. A refusal
  with `-32601` is said on stderr, and MCPdef does not ask again. A stdio
  server may end the listen with `notifications/cancelled` naming it; MCPdef
  opens it again, and sends nothing back.
- The stream holds none of the calls' `max_inflight` places, and has no
  timeout.
- A stream that ends is opened again: at once if it was open at least 5 s.
  Otherwise, as for one that fails, MCPdef waits first, from 1 s doubling to a
  minute, and says so on stderr.
- An SSE event past 16 MiB ends the stream it came on, this one or any other.
- Each time one opens, the tools are listed again, and listen streams are told
  the prompts and resources may have moved: what the server said while none
  was open, or before the first, went unheard.
- The stream ends with its connection. Over HTTP it is dropped, which a
  2026-07-28 server takes as the end. Over stdio, MCPdef sends
  `notifications/cancelled` naming the listen.

It hears it while an upstream opens too, including in the answer to the
opening's `tools/list`, whether the word comes before the tools or after them.
What it then does is in
[OPERATIONS.md § When an upstream's tools change](./OPERATIONS.md#when-an-upstreams-tools-change).

**Upstream, MCPdef ends the session of a per-caller server's instance**
(`isolation = "per-caller"`) once it lets the instance go, and the requests the
instance carried are done: a `DELETE` to the endpoint under its
`Mcp-Session-Id`, with the revision its `initialize` settled and the server's
credentials, as a client that no longer needs a session sends. It waits 5 s for
the answer, whatever it is. An instance that went down is sent none, and one
over the 2024-11-05 bridge has no session to end: its stream is dropped. The
session of the connection MCPdef keeps to a server is not ended.

**Upstream, each server says what it speaks.** `[[server]] spec` takes
`"2025-11-25"` (the default) or `"2026-07-28"`:

```toml
[[server]]
id   = "weather"
spec = "2026-07-28"     # no `initialize`; opened with `server/discover`
```

A legacy upstream gets the `initialize` handshake it expects. A modern one gets
no handshake — the revision removed it — so MCPdef opens with `server/discover`,
checks the revision the config claims is one the server actually lists, and then
puts the protocol version, its own identity and its capabilities on **every**
request it sends. On HTTP the mirrored `Mcp-Method` / `Mcp-Name` headers go with
them, derived from the message being sent so that a request and its headers
cannot disagree. A legacy upstream is sent neither header. Both belong to the
modern wire, where the server checks them against the body; a 2025-11-25 server
does no such check, so there they would be unvalidated claims about the body —
the shape the revision tells a policy-enforcing intermediary to
[reject](#why-a-gateway-cannot-trust-the-mirrored-headers). A call relayed from
a 2026-07-28 client is no exception: MCPdef takes that client's version,
identity and capabilities out of `_meta` first, so the upstream sees what a
2025-11-25 client would have sent rather than a claim to a revision it does not
speak.

What a legacy upstream over Streamable HTTP *is* sent, on every request after
`initialize`, is the `MCP-Protocol-Version` header 2025-11-25 itself requires of
a client
([Protocol Version Header](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#protocol-version-header)).
It names the revision the handshake settled on: the server's answer, which need
not be the `2025-11-25` MCPdef asks for. Without it, a server that cannot tell
otherwise is told to assume `2025-03-26`. `initialize` itself carries none, and
the 2024-11-05 HTTP+SSE bridge, which predates the header, is sent none.

`spec` is a fact about the server, not a preference. Set it wrong and MCPdef says
so at startup, naming the knob, rather than coming up with an empty tool list.

**So one gateway fronts both eras at once**, in either direction: a `2026-07-28`
client can reach a `2025-11-25` server through it, and the reverse. The
allowlist, the argument policy, the pin, the rate limit and the ledger do not
know which wire either side used.

**Tool parameters a server asks to see as headers (`x-mcp-header`).** A server
may annotate a parameter in a tool's `inputSchema` so its value goes in an
`Mcp-Param-{Name}` header too, `{Name}` being the annotation's value
([Custom Headers from Tool Parameters](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#custom-headers-from-tool-parameters)):

```json
"region": { "type": "string", "x-mcp-header": "Region" }
```

A `tools/call` with `"region": "us-west1"` then carries
`Mcp-Param-Region: us-west1`. MCPdef honours this on both of its sides:

- **Upstream, it mirrors.** A modern `tools/call` to a Streamable-HTTP server
  carries a header for each annotated argument, made from the call as it is
  sent, after its `transform` rules, so the header says what the body does. A
  value a header cannot carry as it is goes in the `=?base64?…?=` sentinel; an
  absent or `null` one sends no header. A legacy upstream is sent none.
- **Downstream, it checks.** A modern `tools/call`'s `Mcp-Param-*` headers are
  reconciled with its arguments, by its tool's annotations, before anything
  routes. A header that disagrees, one missing for an argument the body
  carries, one for an argument the body does not carry, and one a header cannot
  carry are each refused with `400` and `-32020`. A number is compared as a
  number, so `42.0` and `42` agree. An object or an array where a tool asks
  for a string, integer or boolean is taken for no value, as no header can
  carry it: the tool's server refuses it by its schema. Only a tool
  `tools/list` shows is checked: a call to one the allowlist hides is refused
  as the call, so a mismatch never tells a caller what a hidden tool's
  annotations are. A legacy request is not checked: 2025-11-25 has no such
  headers.
- **What it does not recognise, it forwards.** An `Mcp-Param-*` header no
  annotation of the tool names goes on to a 2026-07-28 Streamable-HTTP
  upstream as it came, beside the ones MCPdef makes from the body, as the
  revision has an intermediary do: "Intermediate servers that do not recognize
  an `Mcp-Param-{Name}` header **MUST** forward it and otherwise ignore it."
  It is not checked against the body, since nothing says what it should hold.
  - A legacy upstream, and one over stdio or the SSE bridge, is sent none:
    their wire has no such headers.
  - A name the tool's annotations make when the call is sent, after a re-list
    since it was checked, is never forwarded: that header is made from the
    body, or left out with it.
  - At most 32 are forwarded, and 8 KiB of their names and values together.
    A call past either is refused with `431` and `-32600`, never sent with
    some of them left out.

  No other header a client sends goes upstream.
- **A tool whose annotations break the revision's rules is not served.** The
  revision has a client exclude such a tool from `tools/list`: an empty name,
  one that is not an HTTP token (a CR or LF in it would be a header injection),
  two alike but for case, a parameter that is not a `string`, `integer` or
  `boolean`, or one reached other than through `properties` alone (under
  `items`, `oneOf`, `$defs` and the like). MCPdef hides it, refuses a call to
  it (audited under `x-mcp-header`) and logs why, one tool at a time: the rest
  of its server's tools are served. The revision lets a stdio client ignore
  annotations; MCPdef applies the rules whatever the upstream's transport,
  because what it takes from any upstream it serves to clients over HTTP.

Each follows a tool's annotations as its server lists them *now*. They are
judged with the tools, at an opening, a restart and a reload, and again each
time the server says its tools changed, and the listener asks for them as each
request arrives rather than keeping a copy.

**`spec = "auto"` probes.** MCPdef asks for `initialize` and reads the answer:

| The upstream replies | Conclusion |
|---|---|
| a result | **legacy** — and the handshake is already done |
| `-32601` method not found | modern — `2026-07-28` removed `initialize` (SEP-2575) |
| `-32022` unsupported version, or `-32020` header mismatch | modern; only a modern server has a rule for either, and a bare `initialize` carries no `_meta` to satisfy one |
| any other error | legacy — an ordinary rejection is not evidence of an era |
| silence | **neither.** Every revision implements `initialize`, so a server that says nothing is not telling you it is old; it is failing to answer. MCPdef says so and names `spec` |

`initialize` is the right question to ask because it is the only message that is
legal-first in *every* era, and its **absence** is what defines the modern one.
Asking for it is therefore the most direct form of the question — and it sends a
2024-11-05 server nothing it would consider out of order, which a `server/discover`
probe could not claim.

It also means the probe costs nothing on the legacy path. The message it sends is
the message the handshake needed anyway, so a legacy upstream opens in the same
number of round trips as a pinned one. MCPdef carries that reply forward rather
than sending a second `initialize`, which an already-initialized 2025-11-25
session would reject.

**This is what lets `auto` work on HTTP**, where it was once refused by name. An
`HttpClient`'s first send also selects the *binding* — Streamable HTTP versus the
deprecated 2024-11-05 HTTP+SSE bridge — and that negotiation is one-shot. A probe
sent ahead of the opening request would consume it. Probing with `initialize`
removes the conflict rather than working around it, because the probe **is** the
opening request:

| Upstream | Answers the probe | Binding | Era |
|---|---|---|---|
| `2026-07-28` Streamable | `404` + a modern JSON-RPC error | Streamable | modern |
| `2025-11-25` Streamable | `200` + a result | Streamable | legacy |
| 2024-11-05 HTTP+SSE | `404`, no MCP body at all | the bridge | legacy |
| down or unauthorized | `503`, `401` | — | neither; the status is reported |

**A bridge's messages go to its stream's own origin.** The 2024-11-05 bridge's
stream names, in its `endpoint` event, the URL each message is posted to.
MCPdef posts to it only when it is of the stream's own scheme, host and port: a
stream that names another, plain HTTP from an HTTPS stream among them, is
refused before anything is posted there, and the upstream does not open. A
stream cannot have a message sent to a host of its choosing, nor the
credentials `[server.auth]` gives the upstream.

The probe carries its own five-second bound rather than relying on
`upstream_timeout`, which defaults to waiting forever. The two answer different
questions: "how long until I give up determining the wire" is not "how long may a
tool call take".

Which is also why the probe's five seconds are **added to** `upstream_timeout_ms`
when opening an `auto` upstream, not taken out of it. A per-call bound shorter
than the probe would otherwise fire first, so the operator would be told their
upstream missed a deadline they set for something else, with no mention of the
probe that actually ran out. The opening is still bounded, at
`upstream_timeout_ms` + 5s; a pinned upstream is unaffected, because it does not
probe.

`-32601` is the subtle code, because it means opposite things depending on what
was asked, and MCPdef keeps a separate predicate for each:

| Asked | `-32601` means |
|---|---|
| `initialize` | **modern** — the revision removed the method |
| `server/discover` | **legacy** — every modern server must implement it |
| some other method, over HTTP | **modern** — the body proves the endpoint exists at all |

The era is a property of the server, not of a request, so it is resolved once
when the upstream is opened and kept for the life of the connection.

**A 2026-07-28 server may ask the client for something first, and MCPdef
passes that on**
([Multi Round-Trip Requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr),
SEP-2322). Such a server answers a `tools/call`, `resources/read` or
`prompts/get` with an `InputRequiredResult` (`resultType: "input_required"`):
its `inputRequests` name an elicitation, a sampling or the roots, and its
`requestState` is for the client to echo. The client asks again, under a new
id, with its `inputResponses` and that state.

- **What the upstream is told.** A request from a 2026-07-28 client goes up
  with the `elicitation`, `sampling` and `roots` capabilities that client
  declares, as it declares them, and no others. A server may ask only under
  what the client declares, and what it asks comes back to that client. Any
  other request carries `clientCapabilities: {}`, as before: one from a
  2025-11-25 client, and each that MCPdef sends of its own.
- **The interim result goes back as it came**, to a 2026-07-28 client that can
  answer it, after the scanner has read it: what a server asks the user, or
  the client's model, is text it wrote, as a tool result is. No caching hints
  are added: they belong on a complete result. The ledger records the request
  as allowed, with `rule = "input-required"`.
- **It is refused**, audited as a deny under `input-required`, when:
  - the client speaks 2025-11-25, and could not read it, even one that holds
    only `requestState`;
  - it asks for something the client did not declare, such as a sampling from
    a client that declared only `elicitation`, or an elicitation in URL mode
    from one that did not declare `elicitation.url`;
  - it breaks the revision's rules for one: a request that is none of the
    three, `inputRequests` that is not an object, a `requestState` that is
    not a string, or neither of the two.

  A `tools/call` gets the tool error `MCPdef denied: tool '<t>' on '<s>' asked
  for input …`. A read or a prompt get gets JSON-RPC error `-32000` with the
  same text.
- **The retry is a request of its own.** It is routed by the name or URI it
  names, as any other, and meets every gate again: the allowlist, the rules,
  RBAC and the rate limit, where it spends a token of its own. Its
  `inputResponses` and `requestState` go upstream as the client sent them, and
  the ledger holds a second record, for the completed call.
- **The state is the upstream's to check.** The revision tells a server to bind
  `requestState` to the principal that asked. Behind MCPdef, every client
  reaches the upstream with MCPdef's own credentials, so the principal it can
  bind to is MCPdef. A server that relies on the binding cannot tell MCPdef's
  clients apart.

**A 2025-11-25 server's own requests go to a 2025-11-25 client on stdio.**
Such a server asks its client for an elicitation, a sampling or its roots with
a JSON-RPC request of its own, and waits for the answer. MCPdef is that
server's client, and it opens the connection before any client of its own has
said what it can answer.

- **What the server is told.** MCPdef's `initialize` says the server may ask
  for what `[gateway] input_capabilities` names, from `elicitation`, `sampling`
  and `roots`: `elicitation` and `sampling` as `{}`, since an elicitation is a
  form and a sampling uses no tools, and `roots` as `{"listChanged": true}`.
  It names nothing by default. A server that checks what its client declared
  then asks for nothing else, and one that does not is refused all the same.
- **Relayed.** MCPdef sends the request to the client under an id of its own,
  `mcpdef-input-<n>`, when all of these hold:
  - `input_capabilities` names what it asks for;
  - the client is a 2025-11-25 client on stdio, and has said it is initialized
    (`notifications/initialized`);
  - that client declared at `initialize` that it can answer it: `elicitation`
    (`elicitation.url` for one in URL mode), `sampling` (`sampling.tools` for
    one that offers the model tools, with `tools` or `toolChoice`) or
    `roots`;
  - the scanner lets it by. It reads the request's params, what the user or
    the client's model would read, as it reads an interim result;
  - fewer than 16 requests already wait on the client, every server's
    together.

  The client's answer, a result or an error, goes back to the server under the
  server's own id, as the client sent it. The ledger records the request as
  allowed, with `rule = "input-required"`, the request's method, the server,
  and the client as its `agent`.
- **Refused**, recorded as a deny under `input-required`, and logged:
  - `-32601`, ``MCPdef does not relay `<method>` to its client: <why>``, for
    one `input_capabilities` does not name, one the client did not declare,
    one while no such client is served and it is for no call bridged to a
    2026-07-28 client (below), and any other request but a `ping`;
  - `-32603`, `MCPdef blocked: …`, for one the scanner blocks, recorded under
    the scanner's rule;
  - `-32603`, ``MCPdef could not relay `<method>` to its client: <why>``, past
    the 16 waiting.
- **The wait.** A person may be answering, so the client has
  `[gateway] input_timeout_ms`, ten minutes by default. Meanwhile the server's
  calls do not count the wait against `upstream_timeout_ms`. A stdio server
  does not say which call it asks for, so that is every call in flight on that
  connection. Past the timeout, the server is answered `-32603`, and the client
  is sent `notifications/cancelled` naming MCPdef's id. A request the server
  cancels is cancelled with the client the same way, and nothing goes back.
  When the client goes away, its input ended or its output closed, each
  request waiting on it is answered `-32603`.
- **Over Streamable HTTP, off the stream.** A request on a call's answer, or
  on the standalone `GET` stream, waits for the client off that stream, which
  goes on being read: so the server's `notifications/cancelled` for it is
  heard while it waits, and goes no further than MCPdef. The answer is posted
  once it comes, given up after 5 s.
- **While a server opens.** A server may ask as soon as it is told its client
  is initialized, for its roots, say, before it answers MCPdef's
  `tools/list`. That is answered as one after would be, relayed or refused,
  so that the opening does not wait on it. At startup no client is served
  yet, so it is refused; a server that asks only then does not get its roots.
- **A reload** changes `input_capabilities` and `input_timeout_ms` together
  with the scanner, as one step, once what it opens has opened: a request is
  never judged by a new gate and the scanner before it. A server the reload
  opens is told the new `input_capabilities`; one already open keeps what it
  was told as it opened.
- **The client's answer is not scanned.** It is the client's own, as a call's
  arguments are, and goes up as it came.
- **The roots changing.** Each 2025-11-25 server told at `initialize` that
  the roots change is sent `notifications/roots/list_changed` when the client
  sends it, while `input_capabilities` names `roots` and the client served
  declared it can answer for them. It is sent one as well once it can ask
  for them, since a server that asked before then was refused: when the
  client says it is initialized, and when a reload starts naming `roots`. A
  server open before a reload named `roots` was told nothing of them, and is
  sent nothing. A 2026-07-28 server is sent nothing either: it asks in the
  call that needs them. Over HTTP no client is served this way, and no server
  is told.
- **A `ping`** is answered `{}` at once, on stdio, on a 2024-11-05 SSE
  bridge's stream, and in the middle of a Streamable HTTP answer, which
  MCPdef reads as it comes for that reason: the server goes on only once it
  has the answer.

**A 2025-11-25 server's requests during a 2026-07-28 client's `tools/call` go
to that client in an interim result** (the MRTR bridge). A 2026-07-28 client
is never sent a server's own request: it is asked for input in an
`InputRequiredResult`, and answers in a request of its own. MCPdef stands in
between.

- **Which calls.** A `tools/call` from a 2026-07-28 client to a 2025-11-25
  server, declaring at least one capability `[gateway] input_capabilities`
  names. It runs on its own, so that it can wait for the client to ask again.
  A `resources/read` or a `prompts/get` is not bridged: a request during one
  is handled as above.
- **Which call a request is for.** Over Streamable HTTP, a request on the
  call's own answer stream is the call's. Over stdio or a 2024-11-05 SSE
  bridge the wire does not say, so it is the call's only while:
  - the call is the one in flight on that connection, and its caller still
    waits for it;
  - no call given up on may still be running there: one whose caller timed
    out or went, or whose send failed after the request may have left,
    counts until the server answers it.

  Otherwise it is no call's, and is handled as above. A request is never put
  to a client it may not be for.
- **Judged as a relayed one is**, against what the call's client declared on
  the call: `input_capabilities`, the client's capabilities, the scanner, and
  the 16 waiting, every client's together. Refused, the server is answered at
  once, as above, and the call goes on. The ledger records the request under
  the call's caller.
- **Admitted, the call is parked and the client asked.** Its `tools/call` is
  answered with an `InputRequiredResult`: the server's request under the key
  `mcpdef-<n>`, its n-th in the call, and a `requestState` MCPdef made. The
  ledger records the server's request, then the call, as allowed, with
  `rule = "input-required"`.
- **The retry** is the client's `tools/call` of the same tool with the same
  arguments, in any member order, its response under
  `inputResponses["mcpdef-<n>"]`, and the state. It meets every gate a call
  does, and spends a rate-limit token of its own. A gate that denies it
  leaves the call parked. Then:
  - Its state is checked. The retry is refused `-32602`,
    ``MCPdef denied: the retry of tool '<t>' on '<s>' is refused: <why>``,
    and recorded as a deny under `input-required`, when the state is not one
    MCPdef gave (altered, or from before a restart), has expired, was given
    to another caller, or for another tool or other arguments, or continues a
    call that no longer waits for it: a state is good once. The call stays
    parked.
  - The server is answered with the client's response under that key, as a
    result. With none, or one that is not an object, it is answered `-32603`.
  - The retry then waits on the call as its first request did. Another
    request of the server's makes another interim result, under the next key
    and a new state; the call's answer answers the retry, gated as any
    result.
- **The deadline.** A parked call waits `input_timeout_ms` for its retry. Past
  it, the server is answered `-32603`, and the call runs to its end with its
  answer going to no one. The time a call waits on its client does not count
  against `upstream_timeout_ms` (D4).
- **A state** is signed with a key the gateway makes as it starts, and names
  only its exchange and when it expires. The caller, the tool and a digest of
  the arguments stay with MCPdef. A restart voids every state. With several
  replicas, a retry must reach the one that gave the state
  ([DEPLOY.md](./DEPLOY.md)). Clients no credential names are one caller, as
  the ledger has them: among them, holding the state is what binds it.
- **Progress** the call reports after an interim result goes to no one: the
  request it was for has its answer.
- **A client that gives up** on a bridged call before it is parked stops it,
  as any call: its server is told, and it is recorded as `cancelled`.

**A call's progress reaches its client as it runs.** A `tools/call` whose
client asks for progress, with `_meta.progressToken`, goes up under a token of
MCPdef's own: one upstream may be carrying many clients' calls, and their
tokens could collide. The upstream's `notifications/progress` under it goes
back to that client, under the client's own token, and to no one else.
Progress that names no call MCPdef is waiting on, or one already answered, is
dropped. With it go the `notifications/message` log messages a Streamable HTTP
upstream writes in its answer to the call. A log message from a stdio upstream
or a bridge names no call, and is not passed on, as before.

- **Over stdio**, they are written as they come, each before the call's
  result.
- **Over HTTP**, a client that accepts `text/event-stream`, as a 2025-11-25 or
  2026-07-28 client must, gets its answer as an SSE stream once the call has
  something to say before its answer: an event for each message, then the
  answer, which ends the stream. It accepts it by naming it in its `Accept`,
  and not with `q=0`. A call that says nothing first is answered with one JSON
  object, as before, and so is every call from a client that cannot take a
  stream. Nothing goes out until it is known which, since the content type
  cannot change once the first byte has gone.
- **The scanner reads them**, when one is configured: a progress `message`, a
  log message's `data`. A finding drops the message, in redact mode too, or
  in warn mode is logged and lets it by. It never fails the call: the result
  is judged on its own.
- **A client slow to read holds up no one else.** Past what may wait for it,
  more messages are dropped, and a call's answer never is. Over HTTP, a call's
  messages wait for its response in a queue of 64, behind the one event the
  response holds. Over stdio, all of a client's calls' messages wait to be
  written in one queue of 64. With the scanner on, each passes a queue of its
  own first, which is read as fast as the scanner reads and never waits on
  the client.

**A call can be cancelled.** A client gives up on a `tools/call`:

- **a 2026-07-28 client over HTTP** by closing its response stream or its
  connection, as that revision has it, whether its answer had begun to stream
  or not;
- **a stdio client**, of either revision, with `notifications/cancelled`
  naming the request. The request is not answered, and nothing more of it is
  written: its messages still waiting to be are dropped. A 2025-11-25 client
  cannot cancel its `initialize`, as that revision has it; a 2026-07-28 client
  sends none. A `notifications/cancelled` that is not a JSON-RPC 2.0
  notification, under another version or with an `id`, even a null one, is
  ignored, as an invalid cancellation should be.

The call stops. If it had gone up, its upstream is told in the way its own
revision cancels:

- a 2026-07-28 upstream over HTTP by the call's response stream closing, which
  that revision reads as the cancellation;
- a 2025-11-25 upstream over HTTP by `notifications/cancelled` under the
  call's private id, in its session: that revision reads a closed stream as
  nothing. Each is a POST of its own, outside the upstream's `max_inflight`.
  At most 16 are on their way to one upstream at once, each given 10 seconds;
  past those, the upstream is not told, as the revision lets a cancellation be
  lost;
- an upstream over stdio, or the SSE bridge, by `notifications/cancelled` under
  the private id.

A call given up on before it went up, such as a stdio request still waiting
for its turn, is never sent, and its upstream is told nothing.

The ledger records the call as the gates decided it, with
`rule = "cancelled"`. A call MCPdef stops waiting on, past
`upstream_timeout_ms`, is cancelled upstream the same way, as both revisions
have a sender that stops waiting do, and is recorded as an
`upstream-timeout`, as before.

A 2025-11-25 client over HTTP that leaves cancels nothing. That revision
reads a disconnect as no cancellation, and the listener keeps no session that
could tie a later `notifications/cancelled` to the call. Its call runs to its
end and is recorded as it ends.

Left out by decision, in 0.6.0 and 0.7.0 alike, and worth knowing before you point a strict client at it:

| Not relayed | Why, and what happens instead |
|---|---|
| A 2025-11-25 client's `resources/subscribe` | Refused, `-32601`. Over HTTP it has no stream to hear on. A 2026-07-28 client's listen is how a client hears of a resource changing |
| A 2025-11-25 server's requests to a 2025-11-25 client over HTTP, and to a 2026-07-28 client outside a bridged `tools/call` | Refused with `-32601`, not relayed. The HTTP listener keeps no session to say what its client declared at `initialize`. A 2026-07-28 client is asked in an `InputRequiredResult` only for its own `tools/call`, not during a `resources/read` or a `prompts/get`, nor for a request on a pipe that two calls share. A 2025-11-25 client on stdio is relayed to; a 2026-07-28 server's `InputRequiredResult` reaches a 2026-07-28 client |

## What 2026-07-28 changed

Sources: the
[release post](https://blog.modelcontextprotocol.io/posts/2026-07-28/),
[Key Changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog),
[Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http),
[Versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
and
[Caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching).

- **`initialize`/`initialized` removed** (SEP-2575) and **`Mcp-Session-Id`
  removed** (SEP-2567). There is no negotiation handshake at all: every request
  declares its version and the server accepts or rejects it independently.
- **Per-request `_meta`**, in `params`, under a reverse-DNS namespace:
  `io.modelcontextprotocol/protocolVersion`,
  `io.modelcontextprotocol/clientInfo`,
  `io.modelcontextprotocol/clientCapabilities`.
- **Mirrored headers.** `MCP-Protocol-Version` on every POST; `Mcp-Method` on
  every request; `Mcp-Name` on `tools/call`, `resources/read` and `prompts/get`,
  carrying `params.name` or `params.uri`. A server **MAY** additionally mirror
  annotated tool parameters as `Mcp-Param-{Name}` via an `x-mcp-header`
  extension in the tool's `inputSchema`.
- **Values that cannot sit in a header** — non-ASCII, control characters,
  leading or trailing whitespace — are carried as `=?base64?{value}?=`. A server
  **MUST** decode before comparing.
- **Header/body validation is mandatory.** A server that reads the body **MUST**
  reject a request whose headers disagree with it, with `400` and JSON-RPC
  `-32020 HeaderMismatch`.
- **New error codes.** `-32020` header mismatch, `-32022` unsupported protocol
  version (carrying `data.supported`), and `-32601` method-not-found paired with
  HTTP `404`.
- **`server/discover` is mandatory** for servers; clients may use it to learn
  supported versions before sending anything else.
- **The standalone `GET` SSE stream is gone**, along with `Last-Event-ID`
  resumption and `DELETE` session termination. Long-lived notification streams
  come from a `subscriptions/listen` request instead.
- **Servers no longer send JSON-RPC requests.** Sampling, elicitation and roots
  are embedded in results as `InputRequiredResult` and the client retries
  (MRTR, SEP-2322).
- **`resultType` on every result**: `"complete"`, or `"input_required"` for an
  MRTR interim result. A client **MUST** read a missing one as `"complete"`, for
  servers that predate it.
- **Caching hints are mandatory.** A complete result of `server/discover`,
  `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list` or
  `resources/read` **MUST** carry `ttlMs`, a freshness hint that is `>= 0`, and
  `cacheScope`: `"public"`, or `"private"` for a result that must not be shared
  across authorization contexts.

## Why a gateway cannot trust the mirrored headers

The headers exist so an intermediary can route without parsing the body. MCPdef
parses the body anyway — the allowlist, the pin and the rate limit all key on the
tool name — so for MCPdef the headers are something to **check**, never a source
of truth. The specification says as much to intermediaries directly:

> Intermediaries that enforce policy based on mirrored headers **SHOULD** verify
> that the `MCP-Protocol-Version` header indicates a version that requires
> header–body validation. If the version is older or the header is absent, the
> intermediary **SHOULD** reject the request rather than trusting unvalidated
> header values.

The failure this prevents is concrete: a client sends `Mcp-Name: safe_tool` with
a body calling `dangerous_tool`; a gateway that allow-lists on the header lets it
through and the upstream runs the body. `mcpdef-core::wire` makes that shape hard
to write — the trusted facts come back from `validate_headers`, built from the
body, and there is no other way to get them.

With `[gateway] tool_namespace = "prefix"`, the default, the name a client
calls is the prefixed one, `gh__create_issue`, so that is what its `Mcp-Name`
carries and is checked against. MCPdef sends the upstream the name the upstream knows,
`create_issue`, in the body and in the `Mcp-Name` it derives from it.

## Era detection

A dual-era server picks its behaviour **per request**. MCPdef's listener keeps
no connection or session state, so nothing carries over between requests and a
client must not rely on connection affinity:

- a request carrying `_meta.io.modelcontextprotocol/protocolVersion` is modern;
- an `initialize` request is legacy;
- anything else is ambiguous. `WireModel::of` returns `None`, and `wire_check`
  then treats it as legacy where the configured mode serves legacy, and rejects
  it in `modern` mode.

A legacy `tools/call` and a modern one differ only by the `_meta`, which is why
the ambiguous case returns `None` rather than a default — the fallback is the
listener's decision, made against its configured mode, not a guess inside the
classifier.
