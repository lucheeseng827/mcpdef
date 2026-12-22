<img src="docs/images/mcpdef-logo.svg" alt="" width="72">

# MCPdef — MCP Gateway & Governance Plane

A fast, self-hostable, **single-binary MCP gateway & governance plane** in Rust
(shipped as a static-ish multi-arch binary — see the musl + Wasmtime build
caveat under [Install / build](#install--build)).
MCPdef sits *in the data path* between agents and **MCP (Model Context Protocol)**
servers: it multiplexes transports (stdio / legacy HTTP+SSE / Streamable HTTP),
terminates client auth and **brokers** upstream credentials, so a client's token
is never passed through and a server holds only the credentials its own config
gives it, decides **allow / deny / transform** per call, can sandbox untrusted
third-party servers in **WASM (Wasmtime)**, and writes a **tamper-evident audit
ledger** of every tool call. MCP adoption raced ahead of IT governance — orgs
already run dozens of MCP servers with scattered credentials, duplicate servers
across teams, and **no audit trail of which tools agents call**. The category is
under 18 months old, the existing tools are mostly SaaS or early Python/TS, and
the open gap is the one MCPdef fills: a fast, self-hostable, single-binary MCP
gateway with strong sandboxing + audit that a security team would trust *in the
data path*.

MCPdef brings three capabilities together in one gateway: an **MCP gateway /
control plane**, a **WASM (Wasmtime) tool-sandbox runtime**, and an **MCP security
proxy** — inline injection / secret-exfil detection with MCP-wire rule packs. The
OSS engine and the paid `ee/` governance plane share one repository under a
documented open-core boundary (the licensing note is under
[Install / build](#install--build)).

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/lucheeseng827/mcpdef?sort=semver)](https://github.com/lucheeseng827/mcpdef/releases)
[![crates.io](https://img.shields.io/crates/v/mcpdef)](https://crates.io/crates/mcpdef)
[![Docker pulls](https://img.shields.io/docker/pulls/mancube/mcpdef)](https://hub.docker.com/r/mancube/mcpdef)
[![Image size](https://img.shields.io/docker/image-size/mancube/mcpdef?sort=semver&label=image)](https://hub.docker.com/r/mancube/mcpdef)
[![Platforms](https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20arm64-informational)](https://hub.docker.com/r/mancube/mcpdef)

**Status: released.** The current release is **0.7.0**. Each tagged release
publishes:
- signed static binaries for Linux (musl, `x86_64` and `aarch64`) and macOS
  (`x86_64` and `aarch64`), with a CycloneDX SBOM per crate, on the
  [GitHub release](https://github.com/lucheeseng827/mcpdef/releases);
- a multi-arch image (`linux/amd64`, `linux/arm64`), `mancube/mcpdef`;
- the engine crates on crates.io (`cargo binstall mcpdef`, `cargo install mcpdef`);
- a Homebrew formula, `Formula/mcpdef.rb`, in the GitHub repository.

The main branch carries work for the next release, listed under *Unreleased* in
[CHANGELOG.md](./CHANGELOG.md); what 0.7.0 contains is its own section there.

## See it in action

The console is served by the gateway itself, on the admin port
(`[gateway.admin]`, see [Observability](#observability)): no separate frontend
and no external stack. It shows what was called, what was refused and why, and
the ledger behind both. The screenshots are of a live gateway fronting two stdio
servers.

| Overview — calls, allowed and denied, denials by rule, the most-called tools | Audit log — the hash-linked ledger, filtered, verified, exported or tailed live |
|---|---|
| [![MCPdef console overview](docs/screenshots/console-overview.webp)](docs/screenshots/console-overview.webp) | [![MCPdef console audit log](docs/screenshots/console-audit.webp)](docs/screenshots/console-audit.webp) |

| Servers & tools — each upstream, its tools, pin drift and health | Policy — transform, allow and deny rules, RBAC and profiles, read from the config | Inspect — injection and secret-exfil findings |
|---|---|---|
| [![MCPdef console servers and tools](docs/screenshots/console-servers.webp)](docs/screenshots/console-servers.webp) | [![MCPdef console policy](docs/screenshots/console-policy.webp)](docs/screenshots/console-policy.webp) | [![MCPdef console inspect findings](docs/screenshots/console-inspect.webp)](docs/screenshots/console-inspect.webp) |

| Connections — TLS on the listeners and to upstreams, certificates by expiry | Grafana — call rate by decision, denies by rule, calls by server, latency p50/p95 |
|---|---|
| [![MCPdef console connections](docs/screenshots/console-connections.webp)](docs/screenshots/console-connections.webp) | [![Grafana mcpdef gateway governance dashboard](docs/screenshots/grafana-dashboard.png)](docs/screenshots/grafana-dashboard.png) |

## How it fits together

`mcpdef` is **one static binary you drop into the data path** between your MCP
clients and the MCP servers they call. Clients connect over stdio or Streamable
HTTP; you declare the servers to front in a single `mcpdef.toml`. Every
`tools/call` crosses the same gate pipeline — auth → allowlist → pinning →
rate-limit → injection scan — and is written to a tamper-evident audit ledger
**before** it reaches a server. Deny-by-default: a call that isn't explicitly
allowed returns a tool-error and is audited, so the model can self-correct.

```text
   YOUR CLIENTS                       mcpdef                    YOUR MCP SERVERS
   agents · IDE · CI            one binary, in the path         (you declare these)

   agent / IDE   ─┐                        ┌──────────┐    ┌─▶ stdio child process
   app / service ─┼─ stdio · Streamable ──▶│  mcpdef  │──▶─┼─▶ Streamable-HTTP server
   CI / script   ─┘   HTTP (+ bearer JWT)  │ (1 binary)│   ├─▶ legacy HTTP+SSE server
                                           └──────────┘    └─▶ untrusted .wasm (sandbox)

   ┌─ the gate pipeline, in order — one binary; each crate is one stage ──────
   │  mcpdef-transport ▸ speak stdio / Streamable HTTP / legacy SSE; bridge + resume
   │  mcpdef-auth      ▸ OAuth 2.1 resource server (JWKS) + RBAC on the HTTP listener
   │  mcpdef-policy    ▸ deny-by-default allowlist · named profiles · per-argument rules
   │  mcpdef-pin       ▸ pin each tool definition; grade a change, deny + audit a rug-pull
   │  mcpdef-ratelimit ▸ token-bucket limits (per-tool + global) + per-call timeout
   │  mcpdef-inspect   ▸ scan tool descriptions + results for injection / secret exfil
   │  mcpdef-sandbox   ▸ run an untrusted server in-process under Wasmtime (egress-gated)
   │  mcpdef-audit     ▸ append every decision to a tamper-evident, hash-linked ledger
   │  mcpdef-core      ▸ the shared JSON-RPC 2.0 / MCP types the rest are built on
   └──────────────────────────────────────────────────────────────────────────
     allow → forwarded to the server      deny → audited MCP tool-error
```

**The boundary — the MCP tool wire only, never model traffic.** A separate LLM
gateway/router owns *model* requests (provider routing, fallback, token/spend).
`mcpdef` never sits between an agent and a model provider; it sits between an agent
and its **tool servers**, governing the tools / resources / prompts it invokes plus
the initialize/capabilities handshake. That keeps each layer's threat model crisp.

### Inside the binary

[![MCPdef architecture — how one tools/call moves through the single mcpdef binary: front ends, OAuth authentication, the gateway loop, the policy / pin / rate-limit / inspect gates, then a transport or the Wasmtime sandbox to the upstream server, with every outcome written to the hash-linked audit ledger](docs/images/mcpdef-architecture-oss.png)](docs/images/mcpdef-architecture-oss.png)

Every box is one crate in the one binary, and the arrows are the path a single
`tools/call` takes:

1. **Front ends.** A client speaks stdio (`mcpdef run`) or Streamable HTTP
   (`mcpdef run --http` / `mcpdef up`). The HTTP listener binds loopback by
   default, validates `Origin` (a cross-site request gets `403`), sheds load at an
   optional in-flight cap (`503`) and caps request bodies at 2 MiB.
2. **Auth (HTTP only).** `mcpdef-auth` validates the per-request bearer JWT
   against a JWKS and serves the RFC 9728 metadata and challenge. The resulting
   *principal* becomes the audit identity and the input to RBAC.
3. **Gateway loop.** Answers `initialize`, `tools/list` and `ping` itself, listing
   each tool as `<server>__<tool>`, so a name says which server a call goes to
   (`tool_namespace = "off"` lists each as its server names it), routes
   `tools/call` through the gates,
   gathers `resources/list` and `prompts/list` from every server, routes each
   `resources/read`, `prompts/get` and `completion/complete` through the same
   gates to the server that has what it names, and refuses everything else:
   nothing reaches a server ungoverned. A server that says its tools changed
   has them listed again and checked as at connect, and a stdio client is told.
4. **Gates, in order.** `mcpdef-policy` (deny-by-default allowlist and profiles,
   then `transform` rules that rewrite a call's arguments, the per-argument
   allow/deny rules that judge what they made, and RBAC role grants) → `mcpdef-pin` (a tool whose definition drifted from its
   pin is graded: within `pin_accept` it is pinned again and recorded,
   any other drift is hidden and denied) → `mcpdef-ratelimit` (token buckets, per server's
   tool and global) → the upstream → `transform` rules that redact, mask, remove or cut
   what it answered → `mcpdef-inspect` (scans tool descriptions at connect and when they change,
   and results per call, for injection and secret exfiltration, refusing or, in `redact` mode,
   rewriting the secrets in place). A refusal is an MCP tool-error the
   model can read and correct.
5. **Transport or sandbox.** `mcpdef-transport` reaches a stdio child (credentials
   injected via `[server.env]`), a Streamable-HTTP server, or a legacy HTTP+SSE
   server, behind an egress/SSRF guard with DNS pinning. `mcpdef-sandbox` sits
   behind the *same* transport seam and runs an untrusted `.wasm` server
   in-process under Wasmtime (fuel, memory and epoch limits, egress allowlist), so
   every gate applies to it unchanged.
6. **Ledger.** The gateway appends **every** outcome, allow or deny, to the
   append-only hash-linked ledger in `mcpdef-audit`; `mcpdef audit tail` exports
   it to a SIEM, and `[gateway.otel]` sends each call to a tracing backend as an
   OpenTelemetry span, in the agent's own trace. `mcpdef-core` (the JSON-RPC 2.0
   envelope and decision types) is shared by every crate.

The same walkthrough, with the per-gate deny reasons a client sees, is on the
[docs site](https://mcpdef.mancube.net/docs/architecture.html).

### Plug your MCP servers in

Point your client at `mcpdef` and declare each server once. Minimal example —
front a local stdio MCP server with a deny-by-default allowlist:

```toml
# mcpdef.toml
[gateway]
listen = "127.0.0.1:7878"

[[server]]
id        = "github"
transport = "stdio"
command   = ["mcp-server-github"]
tools     = ["list_issues", "get_file_contents"]   # only these are exposed
deny      = ["delete_*"]                            # deny wins over allow
```

```sh
mcpdef up   --config mcpdef.toml              # serve your clients over Streamable HTTP
mcpdef call github__list_issues --args '{}'   # one governed call from the CLI (audited)
mcpdef audit tail --format ocsf               # stream the tamper-evident ledger to a SIEM
```

Then point an MCP client at it — Claude Code / Cursor over stdio (`mcpdef run
--config mcpdef.toml`), or any Streamable-HTTP client at
`http://127.0.0.1:7878/mcp`. It sees each tool as `<server>__<tool>`,
`github__list_issues` here, and calls it so; the allowlist, the ledger and the
pins name it as the server does. `[gateway] tool_namespace = "off"` lists the
servers' own names. Remote **HTTP** servers and untrusted
**WASM-sandboxed** servers are declared the same way — see
[Usage / config sketch](#usage--config-sketch) for all three transports and
[docs/CONFIG.md](./docs/CONFIG.md) for every knob.

### Connectivity vs governance: MCPdef sits *behind* a tunnel, not instead of one

Vendor **private-MCP tunnels** — e.g. [OpenAI's Secure MCP
Tunnel](https://developers.openai.com/blog/connect-private-mcp-servers-to-openai-products),
a customer-run open-source client that reverse-connects (outbound HTTPS +
long-poll) so a hosted product can reach a private MCP server with no inbound
firewall hole — solve **reachability**, not governance. They answer *"how does
the product reach my server"*; MCPdef answers *"what is allowed to run, and is it
audited."* The two are orthogonal and compose: terminate the tunnel locally and
hand its JSON-RPC to MCPdef, which enforces allow/deny/transform + RBAC and writes
the tamper-evident audit record **before** the call reaches the real server.
MCPdef's edge over a vendor tunnel is exactly what a tunnel doesn't provide — a
**customer-held** tamper-evident ledger, a WASM server sandbox, and a path with
**no vendor in it**. (Reachability is the LLM-edge concern; MCPdef stays on the
tool layer.)

## Observability

Turn on `[gateway.admin]` (off by default, a separate port from the MCP data
path) for a **self-served view** of a running gateway — no external stack
required: the console at `/`, Prometheus `GET /metrics`, and the JSON API it
reads (`/api/v1/*`, [docs/API.md](./docs/API.md)). The console shows an
overview, the audit log (paged, filtered, its chain verified, exported, tailed
live), the servers and every tool each offers with why one is hidden, policy,
inspect's findings, the connections and their certificates, and each client's
entry; an operator reloads the config, restarts or tests an upstream and
approves pin drift from it. Metrics are native in-process counters incremented
at each governed decision (no log parsing). Each upstream's health is there too:
whether it is up, its certificate, and how the credentials MCPdef sends it fare
— when they were last taken or refused, and when a token or client certificate
expires — for an alert before one runs out. No secret is shown, nor one a URL
holds.

The console signs people in at your identity provider over **OpenID Connect**
(Keycloak, Entra ID, Okta, Google, authentik or any other; `mcpdef sso init
--provider …` writes the config and says what to set at the provider), and
maps their groups or roles to `console:viewer`, `console:operator` and
`console:admin` ([docs/SSO.md](./docs/SSO.md)). What each of them does there
is in the ledger, as theirs.
**SAML is supported through a broker**, not inside MCPdef: a SAML identity
provider (ADFS, Entra ID, Okta, Shibboleth) signs people in through Keycloak,
which checks the assertions and signs them in to MCPdef over OpenID Connect —
[docs/SAML.md](./docs/SAML.md), and a compose file to try it,
[deploy/compose/sso-saml](./deploy/compose/sso-saml).

The console's pages are shown under [See it in action](#see-it-in-action).
`/metrics` feeds any Prometheus/Grafana setup; an importable dashboard, the one
shown there, is in [deploy/grafana](./deploy/grafana).

## Quickstart — see it working

Every command and output below is real (run from this directory; `$` lines are
the commands). The demo upstream is the `mock_mcp_server` binary this crate
builds, with its `mock` feature, for the integration tests — it exposes a harmless `echo` tool and a
`delete_repo` tool to exercise the deny path. Point the same config at any real
stdio/HTTP MCP server.

```sh
cargo build -p mcpdef --bins --features mock   # `mcpdef` and the demo `mock_mcp_server`

cat > quickstart.toml <<'EOF'
[gateway]
listen = "127.0.0.1:7878"
audit  = "./mcpdef-audit/audit.log"
pins   = "./mcpdef-pins.toml"

[[server]]
id        = "mock"
transport = "stdio"
command   = ["./target/debug/mock_mcp_server"]
tools     = ["echo"]
deny      = ["delete_*"]
EOF
```

Validate, inspect, and make one governed call:

```text
$ ./target/debug/mcpdef validate --config quickstart.toml
ok: quickstart.toml — 1 upstream(s), config valid

$ ./target/debug/mcpdef servers list --config quickstart.toml
ID           TRANSPORT        PROFILE    ALLOWLISTED TOOLS              DENY
mock         stdio            -          echo                           delete_*
1 server(s) governed · allowlist deny-by-default · `mcpdef tools list` for the live tool list

$ ./target/debug/mcpdef call mock__echo --args '{"msg":"hi"}' --config quickstart.toml
echo: {"msg":"hi"}
```

A call the policy denies short-circuits before dispatch, returns an MCP
tool-execution error (so the model can self-correct), exits non-zero, and is
**always audited**:

```text
$ ./target/debug/mcpdef call mock__delete_repo --args '{"name":"prod"}' --config quickstart.toml
Error: MCPdef denied: tool 'delete_repo' matches deny pattern 'delete_*' for 'mock'
```

Both calls landed in the hash-linked ledger as tamper-evident records, after the
record a new ledger begins with, which says its format (one JSON line each — the
full schema is in [docs/CONFIG.md](./docs/CONFIG.md#data-formats--compatibility)):

```text
$ ./target/debug/mcpdef audit tail --config quickstart.toml -n 3
{"seq":0,"ts_unix_ms":1795857908874,"agent":"mcpdef","server":"(ledger)","method":"format","decision":"allow","latency_ms":0,"kind":"ledger","ledger_format":1,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","hash":"9a621f130e8fee2d923ec9fb96d51c6b50cf2f34922ecb67803fcf2eea45bf91"}
{"seq":1,"ts_unix_ms":1795857908874,"agent":"agent:unknown","server":"mock","method":"tools/call","tool":"echo","decision":"allow","latency_ms":0,"tool_digest":"sha256:78648b5820705e7965f0b70303a12c863250e9f149eee19771ff081b09917c88","prev_hash":"9a621f130e8fee2d923ec9fb96d51c6b50cf2f34922ecb67803fcf2eea45bf91","hash":"28f9d63ed0d0ffae0b1192672252988e10f8b7d3758da0c837fd0deeee120fc5"}
{"seq":2,"ts_unix_ms":1795857908885,"agent":"agent:unknown","server":"mock","method":"tools/call","tool":"delete_repo","decision":"deny","rule":"deny-glob","latency_ms":0,"tool_digest":"sha256:8d017d929bca733cb56880804b769c456666e00355542f9240638c9abbb05c8c","prev_hash":"28f9d63ed0d0ffae0b1192672252988e10f8b7d3758da0c837fd0deeee120fc5","hash":"d185b5f39d3a2cf2a2d9753fbbb45e5e9770f9a2fd409e2420c6edf3a11b9d57"}
```

The chain is verifiable offline — any edit or deletion of an *interior* record
breaks every `hash` downstream. (Detecting tail-truncation or whole-file
replacement additionally requires checking against a `(head, count)` sealed
out-of-band — `mcpdef audit verify --head <h> --count <n>`; the local `verify`
proves internal consistency only. Procedure in
[docs/OPERATIONS.md](./docs/OPERATIONS.md#audit-ledger-verification).)

```text
$ ./target/debug/mcpdef audit verify --config quickstart.toml
chain OK · 3 record(s) · head=d185b5f39d3a2cf2a2d9753fbbb45e5e9770f9a2fd409e2420c6edf3a11b9d57
```

Finally, serve it to MCP clients over Streamable HTTP (`mcpdef up` =
`run --http`; loopback-bound, Origin-validated):

```text
$ ./target/debug/mcpdef up --config quickstart.toml
mcpdef 0.7.0 ready · 1 upstream(s) · audit ./mcpdef-audit/audit.log · listening streamable-http 127.0.0.1:7878

$ curl -s -X POST http://127.0.0.1:7878/mcp \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
{"jsonrpc":"2.0","id":1,"result":{"tools":[{"_meta":{"mcpdef/server":"mock"},"description":"echo arguments back","inputSchema":{"type":"object"},"name":"mock__echo"}]}}
```

`tools/list` shows only the allowlisted surface (`delete_repo` is hidden), each
tool by its server's prefix and its own name, and SIEM export streams from the
same ledger:
`mcpdef audit tail --format ocsf | your-siem-forwarder` (also `cef`/`syslog`/`json`/`otlp`).

Safety and audit are **never paywalled**: the complete data path — transport
bridging, allowlists, the tamper-evident ledger, token brokering, RBAC, policy
enforcement, and the WASM sandbox — ships in the free OSS binary.

### Already running MCP servers? Start with no config

`mcpdef up` in a directory with no `mcpdef.toml` reads the MCP servers your
clients already run, from the config files of Claude Code, Claude Desktop,
Cursor, VS Code and Codex. It writes an `mcpdef.toml` that fronts them, and
starts it. Here Claude Code's `.mcp.json` runs the demo server, and Claude Code
was told to run it in this directory:

```text
$ mcpdef up
mcpdef: there is no mcpdef.toml here, so one is written from what your clients run:
  mock: ./mock_mcp_server (from Claude Code)
mcpdef: wrote mcpdef.toml. Point a client at the gateway with `mcpdef connect <client> --write --replace`: it also takes the servers the gateway fronts out of the file it writes, so that the client does not see their tools twice, and names any it still has in another file
mcpdef 0.7.0 ready · 1 upstream(s) · audit ./mcpdef-audit/audit.log · listening streamable-http 127.0.0.1:7878
```

Then, in another shell, point the client at the gateway:

```text
$ mcpdef connect claude-code --write --replace
updated 'mcpdef' in .mcp.json; what it held before is in .mcp.json.bak
took mock out of .mcp.json: the client reaches it through the gateway now
```

- **Nothing is taken away.** The config lets through every tool, resource and
  prompt each server offers. A client sees each tool as `<server>__<tool>`,
  `mock__echo` here: the config says `tool_namespace = "prefix"`.
- **What it adds is the record.** Every call goes in the audit ledger, and
  inspection warns about what it finds without blocking it.
- **A variable the client fills in** (`${GITHUB_TOKEN}`, `${env:API_KEY}`)
  becomes one MCPdef reads from its own environment.
- **An entry that is MCPdef already is not fronted again.**
- **Nothing a directory names runs unasked.** A server only the directory's
  own `.mcp.json`, `.cursor/mcp.json` or `.vscode/mcp.json` names, as a
  repository just cloned may, is fronted only when a client was told to run it
  there. `mcpdef import --project-servers` fronts the rest, for you to read
  first.
- **`up` and `import` change no client's file.** `mcpdef import` prints the
  same config without starting anything, and `--out` writes it. `connect
  --write --replace` is the step that edits the client's file, and it keeps
  a `.bak`.

### Or no gateway at all: a hook

Claude Code and Codex can ask MCPdef before each MCP tool call, with no
proxy in the path. The same config judges the call, and its decision goes to
the same ledger:

```text
$ mcpdef import --out mcpdef.toml
$ mcpdef hook install --config mcpdef.toml --write
updated .claude/settings.local.json, the old one kept as .claude/settings.local.json.bak
$ mcpdef hook install --client codex --config mcpdef.toml --write
wrote .codex/hooks.json
```

Codex runs the hook once you trust it in `/hooks`. A call the config refuses
comes back to the model with why. One it allows goes on as the client would
let it. The client gives up on the hook after 10 seconds (`--timeout`), not
its default ten minutes. What a hook cannot see, a server's tool
definitions and what a call returns, needs the gateway in the path:
[docs/OPERATIONS.md § Hook mode](./docs/OPERATIONS.md#hook-mode-no-proxy-in-the-path).

### Or behind the proxy you already run: filter mode

An estate that routes its MCP traffic through Envoy keeps its routing.
Envoy's `ext_authz` filter asks `mcpdef filter` about each request before it
sends it on. The same config judges it, by the server its path names
(`[[server]] filter_path`), and its decision goes to the same ledger. A
refusal reaches the client from Envoy as a `403` with a JSON-RPC error:

```text
$ mcpdef filter --config mcpdef.toml
mcpdef 0.7.0 filter ready · 1 server(s) routed · audit /var/lib/mcpdef/audit.log · listening 127.0.0.1:7880
```

As with a hook, what only the path sees, a server's tool definitions and
what a call returns, needs the gateway there. The Envoy configuration, and
what is judged, are in
[docs/OPERATIONS.md § Filter mode](./docs/OPERATIONS.md#filter-mode-behind-a-proxy-that-routes).

### Event flow: a governed `tools/call` (with the WASM sandbox)

Every call crosses the same governance pipeline before it reaches an upstream;
the **in-path Wasmtime sandbox** is just one kind of upstream behind that seam, so
the same allowlist/RBAC/policy/pin/audit gates apply to it. The sequence below
traces a `tools/call` to a sandboxed server through that governance pipeline.

```mermaid
sequenceDiagram
    autonumber
    actor Agent
    participant GW as mcpdef gateway
    participant Gov as allowlist · RBAC · pin · rate-limit
    participant SB as WASM sandbox (Wasmtime)
    participant Eg as egress allowlist
    participant Aud as audit ledger

    Agent->>GW: tools/call (+ bearer token)
    GW->>GW: validate JWT per request (JWKS, HTTP listener)
    GW->>Gov: allowlist + RBAC + pin/rug-pull + rate limit
    alt denied
        Gov-->>GW: deny
        GW->>Aud: append record (deny)
        GW-->>Agent: MCP tool-execution error
    else allowed → sandboxed upstream
        Gov-->>GW: allow
        Note over GW,SB: transport = "wasm" (core module) or "wasm-component"<br/>instance reused · runs on blocking pool · fuel + epoch re-armed per call
        GW->>SB: send(request)
        opt component makes an outbound TCP connect
            SB->>Eg: socket_addr_check(ip:port)
            Eg-->>SB: permit iff allowlisted AND check_socket_ip ok
        end
        SB-->>GW: response  (or trap: out-of-fuel / deadline / egress-denied)
        GW->>Aud: append record (allow / sandbox)
        GW-->>Agent: governed response
    end
```

The **core-module** path (`transport = "wasm"`) runs against an empty linker — zero
ambient capability, so the `opt` egress step never applies. The **component** path
(`transport = "wasm-component"`) adds capability-scoped WASI whose only grant is
outbound TCP, and that is what the egress allowlist gates (default deny-all). The
Phase-3 policy-as-code engine (with its `transform` rules over arguments and
results) and the inline injection / secret scan (refusing, or redacting in place)
sit in the governance step; the gates shown are those a sandboxed call meets.

## Performance

These are measured numbers, of the gateway after 0.4.0 as the release now builds it. They
come from a 4-vCPU cloud VM, with the client, the gateway and the upstream on one machine and
one client calling:

- **An allowed call:** the gateway adds 109–143 µs at the median and 0.25–0.55 ms at p99.
- **With a bearer token checked on every call:** 154–212 µs at the median and 0.38–0.80 ms
  at p99.
- **A call it refuses:** it comes back about as fast as a direct call to the server.
- **With each audit record fsynced before the answer** (`[gateway] audit_fsync`): another
  0.28–0.39 ms at the median, most of it the disk's own `fdatasync`.
- **A fresh instance of a compiled WASM component:** 19–20 µs at the median, 39–50 µs at p99.
- **Memory:** idle, fronting ten servers, it holds 8.6–10.2 MiB resident.
- **From install to the first governed call:** about 2 s from the release tarball, nearly all
  of it the download. The commands in this README take 9–14 ms after it, through the gateway or
  a hook. `cargo install mcpdef` compiles for four and a half minutes first. From 0.5.0,
  `cargo binstall mcpdef` installs the release binary instead.

The ranges span three runs each of the glibc and the static musl builds. The static build is
the one the release tarballs and the container image carry. The project's own bar is 500 µs
added at p99 for an allowed call with cached keys. **The static build met it in all three
runs, the glibc build in two.** Over runs ten times as long, both sit at the bar rather than
under it. The bar's other four rows are met: the same call with an fsync per audit record
(on this VM's disk), refused calls, idle memory and WASM instantiation.
[docs/PERFORMANCE.md](./docs/PERFORMANCE.md) has:

- the numbers for both builds, at one client and at sixteen;
- where a call's time goes;
- the time from installing it to the first governed call, step by step;
- the bar, row by row, with the status of each;
- what the numbers leave out;
- how to run the measurement yourself.

Every pull request that changes the engine is measured against its base in CI.

## Install / build

The OSS engine crates live at the repository root (Apache-2.0); the paid
governance plane lives under `ee/` (Business Source License 1.1, its own
workspace, never packaged into the public crates). BSL 1.1 permits customers to
self-host the paid plane inside their own VPC and auto-converts to Apache-2.0
after the Change Date.

Install the release binary, from the release archives:

```sh
cargo binstall mcpdef                       # the release binary, in seconds
cargo install mcpdef --locked               # or compile it: the gateway alone
cargo install mcpdef --locked --features mock   # with the quickstart's demo server
docker pull mancube/mcpdef:v0.7.0           # or the container image
```

Or build the binary `mcpdef`:

```sh
cargo build -p mcpdef --release            # target/release/mcpdef
cp mcpdef.example.toml mcpdef.toml         # then edit upstreams/policy before running
cargo run   -p mcpdef -- run --config mcpdef.toml
cargo run   -p mcpdef -- servers list
```

The single binary fronts every agent action, so low latency and low memory are
product requirements, not nice-to-haves — that is why it is Rust + Tokio, and why
the **Wasmtime** sandbox (Rust's strongest area) is
in-binary rather than a SaaS add-on. Because Wasmtime's Cranelift backend embeds
a JIT, the fully-static `*-linux-musl` build has to be validated against that
backend (the JIT path may fall back to glibc/distroless) — hence "static-ish,"
not a blanket fully-static promise. A fully-static, no-JIT profile (the Pulley
interpreter) is available for locked-down hosts that forbid W^X pages.

**On a host with no route out**, it installs and runs as anywhere else. MCPdef
has no update check, no telemetry and no license check, and it connects only to
what its config names. [docs/DEPLOY.md](./docs/DEPLOY.md#on-a-network-with-no-route-out)
says what to carry across, and how a policy update is made there. Before each
change merges, CI installs the static build in a container with no network and
runs this README's commands and a policy update under strace. The check fails
on any network call past loopback.

## Usage / config sketch

MCPdef runs with one config file declaring the servers it fronts. Allowlists are
the fast, declarative first gate (tools, and resource-URI and prompt
allowlists, where none listed exposes none); the policy engine (`[[policy]]`)
does the richer per-agent/per-arg logic, and its `transform` rules rewrite a
call's arguments and redact, mask, remove or cut what comes back. Every knob is documented in
[docs/CONFIG.md](./docs/CONFIG.md); a full commented example is
[`mcpdef.example.toml`](./mcpdef.example.toml).

```toml
# mcpdef.toml
[gateway]
listen = "127.0.0.1:7878"          # Streamable HTTP listener, Origin-validated, localhost-bound
audit  = "./mcpdef-audit/audit.log"  # hash-linked ledger (JSONL)
pins   = "./mcpdef-pins.toml"        # tool-def pinning + rug-pull detection

[[server]]
id        = "github"
transport = "stdio"
command   = ["mcp-server-github"]
tools     = ["list_issues", "get_file_contents"]   # only these tools exposed
deny      = ["delete_*"]                            # glob deny; deny wins over allow

[[server]]
id        = "internal-db"
transport = "streamable-http"
url       = "https://mcp.internal/mcp"              # egress/SSRF-guarded, DNS-pinned

[[server]]
id        = "scraper"
transport = "wasm-component"       # untrusted server as a wasm32-wasip2 component, run in Wasmtime
wasm      = "./servers/scraper.component.wasm"
wasm_allow_egress = ["10.0.0.7:8443"]               # outbound TCP allowlist (ip:port; deny-all otherwise)
```

```sh
mcpdef run  --config mcpdef.toml                     # serve the client over stdio (mcpdef up = run --http)
mcpdef import --out mcpdef.toml                    # a config fronting the MCP servers your clients already run
mcpdef hook install --write                        # or no gateway: Claude Code (or --client codex) asks MCPdef first
mcpdef filter                                      # or behind Envoy: its ext_authz filter asks MCPdef about each request
mcpdef call github__list_issues --args '{}'        # one-shot governed tool call (audited)
mcpdef tools list --cost                           # what each server's tools cost every agent's context
mcpdef audit verify                                # offline chain check (--head/--count: verify against a seal)
mcpdef audit tail --format ocsf                    # SIEM export (also cef/syslog/json/otlp)
mcpdef receipts export --key mcpdef-receipts.jwk   # tool calls as signed receipts anyone can check offline
mcpdef pin && mcpdef diff-tools                      # approve tool definitions / detect rug-pulls
mcpdef conform https://mcp.example.com/mcp         # what a server speaks, and its tools' hygiene, calling none
mcpdef conform --server github --require 'tools.*' # a configured server, as the gateway opens it; non-zero on a finding
mcpdef bundle apply mcpdef-8.bundle --trust keys.json  # a signed policy update, never an older one
mcpdef up --bundle-trust keys.json                 # and run only a config a signed bundle holds
```

## Documentation

The same docs are readable online, with no GitHub account or checkout needed, at
**[mcpdef.mancube.net/docs](https://mcpdef.mancube.net/docs/index.html)**.

| Doc | What's in it |
|---|---|
| [README.md](./README.md) | This file — overview, the gap, a verified quickstart session + audit record, install, the boundary note. |
| [docs/CONFIG.md](./docs/CONFIG.md) | **Reference.** Every knob: `mcpdef.toml` keys (gateway, auth, rate limits, egress, roles, profiles, servers/sandbox), CLI flags, on-disk data formats (ledger, pin store). |
| [docs/STABILITY.md](./docs/STABILITY.md) | **Policy.** What 1.0's version number covers and what it does not, and the format each file MCPdef keeps says. |
| [docs/API.md](./docs/API.md) | **Reference.** The wire surface as built: HTTP listener endpoints + status codes, the MCP method dispatch, the `tools/call` gate order and every deny rule/error a client can see. |
| [docs/WIRE.md](./docs/WIRE.md) | **Reference.** The two MCP eras — legacy `2025-11-25` and stateless `2026-07-28` — what each revision changed, how to pick one per listener and per upstream, and what is left out by decision, and why. |
| [docs/PERFORMANCE.md](./docs/PERFORMANCE.md) | **Reference.** What the gateway adds to a call, measured on a named machine for both Linux builds; where a call's time goes; the bar it is held to, row by row, including the rows it does not meet yet; and how to measure it yourself. |
| [docs/OPERATIONS.md](./docs/OPERATIONS.md) | **Runbook.** Deploy, what state to back up, the audit-ledger verification procedure (incl. out-of-band seals), probing a server before fronting it, an upstream for each caller, monitoring, symptom-first troubleshooting, security posture. |
| [docs/DEPLOY.md](./docs/DEPLOY.md) | **Deploy.** Run on a cloud VM (docker/podman-compose) or Kubernetes (the [`deploy/helm/mcpdef`](./deploy/helm/mcpdef) chart), plus the importable Grafana dashboard, and a dagron workflow's tool calls through the gateway. |
| [docs/SSO.md](./docs/SSO.md) | **Guide.** Signing in to the console at Keycloak, Entra ID, Okta, Google, authentik or any OpenID Connect provider: `mcpdef sso init`, each provider's particulars, and what to do when it does not work. |
| [docs/SAML.md](./docs/SAML.md) | **Guide.** SAML sign-in to the console through a broker: why, a compose file to try it, and ADFS, Entra ID, Okta and Shibboleth behind Keycloak. |
| [docs/DOCKERHUB.md](./docs/DOCKERHUB.md) | The published container image — tags, a quick `docker run`, and where MCPdef fits in a stack. |

Repo-level docs:

- [CONTRIBUTING.md](./CONTRIBUTING.md) — how to build, test, and submit changes (DCO sign-off).
- [SECURITY.md](./SECURITY.md) — private, embargoed vulnerability disclosure.
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — community expectations.
- [RELEASING.md](./RELEASING.md) — how releases are cut, signed (cosign/SBOM/SLSA), and verified.
- [CHANGELOG.md](./CHANGELOG.md) — release history and MCP spec-revision support.
- [`mcpdef.example.toml`](./mcpdef.example.toml) — a fully-commented reference config.

The crate layout is in the table below.

## Status

**0.7.0.** The design doc set is complete, and the gateway ships as a
working Cargo workspace under [`crates/`](./crates):

| Crate | Role |
|---|---|
| [`mcpdef`](./crates/mcpdef) | the single binary — config, the gateway proxy loop, the downstream **Streamable HTTP listener** (`run --http` / `up`, with **OAuth 2.1** termination + **RBAC**, and **TLS** from files or a local CA of its own), CLI (`run`/`up`/`import`/`hook`/`hook install`/`filter`/`bridge`/`connect`/`call`/`validate`/`doctor`/`version`/`servers list`/`tools list`/`audit verify`/`audit tail`/`receipts key`/`receipts jwks`/`receipts export`/`receipts verify`/`bundle key`/`bundle jwks`/`bundle sign`/`bundle verify`/`bundle apply`/`egress show`/`tls init`/`tls show`/`tls export-ca`/`tls issue`/`tls revoke`/`tls pin`/`pin`/`diff-tools`/`conform`) |
| [`mcpdef-core`](./crates/mcpdef-core) | the normalized JSON-RPC 2.0 envelope + MCP method/decision types (MCPdef's own — the project has no MCP SDK dependency) |
| [`mcpdef-transport`](./crates/mcpdef-transport) | the `Transport` trait + stdio child (with **token-broker env injection**), **Streamable HTTP + legacy HTTP+SSE bridge**, a call's **progress handed on as it is read**, an upstream's **own streams** (a 2025-11-25 server's `GET` stream, a 2026-07-28 server's `subscriptions/listen`), a server's **requests answered by the call they came for**, and the **egress/SSRF guard** (metadata block + DNS pinning) |
| [`mcpdef-sandbox`](./crates/mcpdef-sandbox) | the **in-path WASM sandbox** — run an untrusted MCP server under **Wasmtime** behind the same `Transport` seam, with **fuel** (CPU) + **memory** caps and an **optional wall-clock deadline** (epoch). Two paths: a **core module** against an **empty linker** (zero ambient capability — no fs/net/clock), or a **`wasm32-wasip2` component** (the `mcpdef:server` WIT world) under **capability-scoped WASI** whose only grant is outbound TCP, gated by a **per-destination egress allowlist** (default deny-all; reuses the egress IP classification) |
| [`mcpdef-policy`](./crates/mcpdef-policy) | the deny-by-default tool allowlist (**glob allow/deny + reusable named profiles**), the **RBAC** role→grant model, and the **policy-as-code** rule engine — per-agent / per-argument allow/deny (`[[policy]]`) layered over the allowlist |
| [`mcpdef-secrets`](./crates/mcpdef-secrets) | **secret references** — a value from a file, a variable or the config itself, read when needed into memory wiped on drop, and never printed |
| [`mcpdef-auth`](./crates/mcpdef-auth) | the **OAuth 2.1 Resource Server** — per-request bearer JWT validation against a JWKS (asymmetric-only, algorithm-confusion-safe), RFC 8707/9068 audience, RFC 9728 Protected Resource Metadata + `WWW-Authenticate` challenge |
| [`mcpdef-pin`](./crates/mcpdef-pin) | **tool-def pinning + rug-pull detection** — canonical tool-def hashing, a persistent pin store, and each drift graded `info`/`risky`/`breaking` |
| [`mcpdef-conform`](./crates/mcpdef-conform) | **probing a server without calling a tool** — the revisions it speaks, its handshake and sessions, its tools' schemas, names, descriptions, annotation claims and pin digests, and how it refuses what it does not serve; what `mcpdef conform` runs |
| [`mcpdef-ratelimit`](./crates/mcpdef-ratelimit) | **token-bucket rate limiting** (per-tool + global) for the `tools/call` hot path |
| [`mcpdef-inspect`](./crates/mcpdef-inspect) | **inline injection / secret-exfil scanning** — a rule pack over tool descriptions (at connect) + tool-call results (per call), with off/warn/enforce/redact modes |
| [`mcpdef-audit`](./crates/mcpdef-audit) | the append-only, hash-linked, tamper-evident ledger + offline `verify` + OCSF/CEF/syslog SIEM export + OTLP spans + signed receipts |

What works today: a transport-multiplexing reverse proxy that fronts upstream MCP
servers over **stdio**, **Streamable HTTP**, or the **legacy 2024-11-05 HTTP+SSE
bridge** — including the dual-transport **probe/fallback** (try Streamable HTTP,
fall back to legacy on a 400/404/405) and **`Last-Event-ID` resumption**. It runs
the initialize/`tools/list` handshake, aggregates and allowlist-filters
`tools/list`, enforces the allowlist on `tools/call` (deny-by-default; a denial
returns a tool-execution error and is **audited**), and appends every governed
call to the hash-linked ledger. HTTP upstreams pass through an **egress/SSRF
guard** (cloud-metadata always blocked, private/loopback configurable, HTTPS for
public hosts, DNS-pinned). Allowlists support **globs and named profiles**, and a
gateway can be scoped to an **active profile** (`mcpdef run --profile readonly`) to
cut the tool surface an agent sees. `mcpdef tools list --cost` shows what that
saves: the bytes each server's tools take up in `tools/list`, which every agent
reads into its context, and an estimate of the tokens. With `[gateway] pins`
set, MCPdef **pins each
tool's definition** and grades a change a server makes to it after approval: one
within `[gateway] pin_accept` (by default, one that means nothing) is pinned again
and recorded, and any other is denied + audited as a `rug-pull`, with its grade and
what changed (`mcpdef pin` / `mcpdef diff-tools`), including while it runs: a server
that sends `notifications/tools/list_changed` has its tools listed and checked
again. A 2026-07-28 server that must ask the user something first can: its
`InputRequiredResult` is scanned, audited and passed back to a client that can
answer it, and the client's retry is governed as a new call. A 2025-11-25 server that
asks its client for an elicitation, a sampling or its roots reaches a client that can
answer, as `[gateway] input_capabilities` allows: a 2025-11-25 client on stdio gets the
request, and a 2026-07-28 client an interim result whose retry answers the server. It defends its own
availability with
**token-bucket rate limiting** (per-tool + global → a `rate-limited` audit) and a
**per-call upstream timeout**, five minutes unless set (a wedged upstream is failed as `upstream-timeout`,
not left to hang), and it **supervises its upstreams**: they open in parallel, one
that cannot start does not stop the gateway, and one that goes down is restarted
with backoff while calls to it fail fast (`upstream-down`). A server set to
`isolation = "per-caller"` gives each caller an **upstream of its own**, a process or
an HTTP session opened by the caller's first request, at most `max_instances` at once
and stopped once idle. No other caller's request reaches a caller's process, or what it
keeps, a browser's pages and sign-ins say. Over HTTP, callers are kept apart as far as the
server keeps each session's state apart, which MCPdef cannot check: one that keys its state
on the credentials it is sent, the same for every caller, needs a process per caller, over
stdio ([OPERATIONS.md](./docs/OPERATIONS.md#an-upstream-for-each-caller)). It **reloads its config**
on `SIGHUP`, or on a change with `[gateway] watch_config`, whole or not at all and
without dropping a call in flight. Clients reach mcpdef over **stdio** or the **downstream
Streamable HTTP listener** (`mcpdef run --http`) — `Origin`-validated (cross-site →
`403`), loopback-bound, with an opt-in in-flight load-shedding cap. It serves
**HTTPS** itself with `[gateway.tls]`: a certificate from files, as cert-manager or
certbot writes it, swapped whole at a reload, or one a **local CA** of its own
issues and renews, the CA made by `mcpdef tls init`, which prints how each client
trusts it, and **name-constrained** to the gateway's own names, so that clients
refuse a certificate its key signs for any other. With **mTLS**
(`[gateway.tls.client_auth]`) it asks each client for a certificate, checked
against the agents' CAs and CRLs at the handshake and again after a reload
brings new ones, and takes one of its names as who the client is: a **SPIFFE
ID** under the X509-SVID rules, a DNS name, an email address or the subject's
common name. That identity is the audit identity (`cert:…`), or the `actor`
behind a token's subject, and `[[identity.cert_map]]` gives it its roles. Behind a
proxy such as **Envoy or Istio** terminating TLS in front (`[gateway.trusted_proxy]`), it
reads the certificate the proxy forwards, in RFC 9440's `Client-Cert` or in XFCC,
from the proxy's addresses alone, and checks it the same way. That listener
can **terminate OAuth 2.1**: with `[gateway.auth]` set, a request must carry a
valid bearer JWT (validated per request as an OAuth 2.1 **Resource Server** —
signature against the JWKS, `aud`/`iss`/`exp`/`nbf`, asymmetric-only), or, as its
`methods` and `require` say, a client certificate in its place or beside it. A
request refused for its token, missing or invalid, gets `401` + a `WWW-Authenticate`
challenge pointing at the **RFC 9728 Protected Resource Metadata** document, and one
refused for its certificate `403`; a token's subject becomes the audit identity.
**RBAC** roles (`[[role]]`, keyed on the token's scopes/roles,
or on the roles `[[identity.cert_map]]` gives a certificate without one)
layer over the allowlist, and a stdio upstream's brokered credential is injected
via **`[server.env]`** so a client's bearer is never passed through; each value can
be read from a file, a variable or a command at every start of the server, so the
config need not hold it. An HTTP upstream gets its own via **`[server.auth]`**: a
bearer token, a header of its own or HTTP Basic, read again when the upstream
answers `401`, or a token MCPdef fetches by the **OAuth client credentials
grant**, kept until 30 s before it expires, with one fetch however many calls
need it. With **`[gateway] strict = true`** (or `mcpdef validate --strict` in CI),
what would be a warning is an error: a secret written in the config, a secret file
others can read, a certificate not checked, credentials sent in the clear, a listener
other machines reach with neither TLS nor auth. An upstream
can also be an **untrusted MCP server run in-path under Wasmtime** — MCPdef executes
it itself, no child process — with each call bounded by a **fuel** budget (CPU), a
**linear-memory ceiling**, and an **optional wall-clock deadline** (`wasm_deadline_ms`,
via epoch interruption). A core module (`transport = "wasm"`) runs against an
**empty linker** (no filesystem, network, or clock; a module importing WASI fails
to load). A **`wasm32-wasip2` component** (`transport = "wasm-component"`, the
`mcpdef:server` WIT world) runs under **capability-scoped WASI** that grants nothing
by default; its only possible host capability is outbound TCP, gated by a
**per-destination egress allowlist** (`wasm_allow_egress`, default deny-all,
reusing the egress IP classification so cloud-metadata/special-use is always
blocked). The same governance (allowlist, RBAC, audit) applies to either as to any
other upstream. The tamper-evident ledger is reachable and SIEM-exportable from
the CLI (`mcpdef audit verify` / `mcpdef audit tail --format ocsf`). For demos and scripts, **`mcpdef up`** is
shorthand for `run --http` and **`mcpdef call <tool>`** invokes a single tool, by the
name `tools/list` gives it, through the governance path (allowlist/profiles/pinning/rate-limit + audit; RBAC gates
authenticated HTTP callers, not this local CLI) and prints the result. **`mcpdef conform`**
probes a server before it is fronted, calling none of its tools: the revisions it speaks,
how its session opens and ends, each tool's digest and hygiene, and how it refuses what it
does not serve. Each file it begins or writes, a ledger among them, says its format, and one
of a newer format than this release knows is refused, not misread: [docs/STABILITY.md](./docs/STABILITY.md) says
what 1.0 keeps. Driven by one
[`mcpdef.toml`](./mcpdef.example.toml). Speaks MCP **2025-11-25** by default and the stateless
**2026-07-28** revision when asked: `[gateway] wire` picks what the listener
serves, `[[server]] spec` what each upstream speaks, and one gateway can front
both at once. On the newer revision a call's progress reaches its client while it
runs, a client can cancel a call and have its server told, and `subscriptions/listen`
tells a client of a list or a resource changing. See [docs/WIRE.md](./docs/WIRE.md) for
what each era gets, and what is left out and why.

```sh
cargo run -p mcpdef -- validate --config mcpdef.example.toml
cargo run -p mcpdef -- up --config mcpdef.example.toml          # bring it up over Streamable HTTP (= run --http)
cargo run -p mcpdef -- call github__list_issues --args '{}' --config mcpdef.example.toml  # one-shot governed tool call
cargo run -p mcpdef -- audit verify    # offline hash-chain check
cargo test --workspace  # 1,696 tests: unit + stdio/HTTP transports + streamed answers + cancellation + listen streams + server requests (relay, MRTR bridge) + per-caller upstreams + conform + TLS/mTLS + egress + policy + pin (drift grades) + bundles + rate-limit + OAuth/RBAC + wasm-sandbox + inspect + ledger + file formats (0.6.0's files) + receipts + hook + filter + OTel + console API + CLI
```

The **policy-as-code** engine's `transform` rules (Phase 3) now rewrite a tool
call's arguments before its per-agent / per-argument allow/deny rules judge
them, and redact, mask, remove or cut a result, a tool call's or a read's,
before inspect sees it.
Phase 4 has now landed — the in-path **Wasmtime sandbox**: an untrusted MCP server
run behind the gateway with fuel + memory + epoch caps, as either a zero-capability
**core module** (`transport = "wasm"`) or a **`wasm32-wasip2` component**
(`transport = "wasm-component"`) under capability-scoped WASI with a per-destination
**egress allowlist**. It joins Phase 2 (OAuth 2.1 termination + token broker +
RBAC on the HTTP listener) and the egress/SSRF guard that shipped early. The
category is fresh and **crowding fast** — highest reward, highest competition
velocity — so the build sequence front-loads the differentiators (in-path WASM
sandbox + tamper-evident audit) that the SaaS/early-Python incumbents can't match.
