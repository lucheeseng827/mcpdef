# mcpdef

The single MCPdef binary — config, the transport-mux gateway proxy loop, the downstream Streamable HTTP listener, and the CLI.

Part of **[MCPdef](https://github.com/lucheeseng827/mcpdef)** — a fast, self-hostable,
single-binary MCP gateway & governance plane. This is the binary crate that ties
the engine crates together; it is what most users install.

## What it does

- Runs the transport-multiplexing reverse proxy that fronts upstream MCP servers (stdio / Streamable HTTP / legacy HTTP+SSE).
- Serves clients over the downstream Streamable HTTP listener (Origin-validated, loopback-bound) with OAuth 2.1 termination + RBAC, and over HTTPS with `[gateway.tls]`: a certificate from files, or one a name-constrained local CA of its own issues and renews. With mTLS (`[gateway.tls.client_auth]`), a client's certificate is who it is: a SPIFFE ID, a DNS name, an email address or a common name, mapped to roles by `[[identity.cert_map]]`, and checked again after a reload brings a new CA or CRL. Behind a proxy that terminates TLS (`[gateway.trusted_proxy]`), the certificate it forwards in RFC 9440's `Client-Cert` or in XFCC, read from its addresses alone and checked the same way.
- Enforces the full governance pipeline — allowlist, RBAC, pinning, rate limits, egress guard, WASM sandbox — and writes the tamper-evident audit ledger.

## Quickstart

Run from the workspace root. The demo upstream is `mock_mcp_server`, which this
crate builds with its `mock` feature for its own tests: a harmless `echo` tool and
a `delete_repo` tool to show a denial. Every output below is real.

```sh
cargo build -p mcpdef --bins --features mock

cat > quickstart.toml <<'EOF'
[gateway]
listen = "127.0.0.1:7878"
audit  = "./mcpdef-audit/audit.log"
pins   = "./mcpdef-pins.toml"
wire   = "dual"   # serve 2025-11-25 and 2026-07-28 clients on one endpoint

[[server]]
id        = "mock"
transport = "stdio"
command   = ["./target/debug/mock_mcp_server"]
tools     = ["echo"]
deny      = ["delete_*"]
EOF
```

One allowed call, one denied call (exit status 1), and the ledger that recorded both:

```text
$ ./target/debug/mcpdef validate --config quickstart.toml
ok: quickstart.toml — 1 upstream(s), config valid

$ ./target/debug/mcpdef call mock__echo --args '{"msg":"hi"}' --config quickstart.toml
echo: {"msg":"hi"}

$ ./target/debug/mcpdef call mock__delete_repo --args '{"name":"prod"}' --config quickstart.toml
Error: MCPdef denied: tool 'delete_repo' matches deny pattern 'delete_*' for 'mock'

$ ./target/debug/mcpdef audit verify --config quickstart.toml
chain OK · 3 record(s) · head=31289278d71ebae79eff40b17b3706a53776d32f137db1a8485db62d84c61d99
```

Your `head` differs: each record's hash covers its timestamp. Next, serve the
same config over Streamable HTTP and list the tools in each wire era:

```text
$ ./target/debug/mcpdef up --config quickstart.toml
mcpdef 0.7.0 ready · 1 upstream(s) · audit ./mcpdef-audit/audit.log · listening streamable-http 127.0.0.1:7878

$ curl -s -X POST http://127.0.0.1:7878/mcp \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
{"jsonrpc":"2.0","id":1,"result":{"tools":[{"_meta":{"mcpdef/server":"mock"},"description":"echo arguments back","inputSchema":{"type":"object"},"name":"mock__echo"}]}}

$ curl -s -X POST http://127.0.0.1:7878/mcp \
    -H 'Mcp-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}'
{"jsonrpc":"2.0","id":2,"result":{"cacheScope":"private","resultType":"complete","tools":[{"_meta":{"mcpdef/server":"mock"},"description":"echo arguments back","inputSchema":{"type":"object"},"name":"mock__echo"}],"ttlMs":0}}
```

`delete_repo` is not listed: the allowlist decides what a client sees as well as
what it may call. The 2026-07-28 answer carries the caching hints that revision
requires. The longer walkthrough, with `audit tail`, is the
[project Quickstart](https://github.com/lucheeseng827/mcpdef#quickstart--see-it-working).
The wire eras are covered in [docs/WIRE.md](https://github.com/lucheeseng827/mcpdef/blob/main/docs/WIRE.md).

Subcommands (`mcpdef help <command>` for each): `run`, `up`, `import`, `bridge`,
`connect`, `call`, `hook`, `filter`, `validate`, `doctor`, `servers`, `tools`,
`audit`, `receipts`, `bundle`, `egress`, `pin`, `diff-tools`, `conform`, `tls`,
`auth`, `keys`, `admin`, `sso`, `version`.

## Architecture

How this crate's modules fit together, as built. The `mcpdef-*` boxes are the
engine crates it ties together. `run` serves one client over stdio. `up` (or
`run --http`) serves many over the HTTP listener. `filter`, `hook` and `bridge` are
other ways in, each described in its own module (`filter.rs`, `hook.rs`,
`bridge.rs`), and are left out here.

```mermaid
flowchart LR
    CLI["main.rs: CLI"] --> CFG["config.rs: mcpdef.toml"]
    CFG --> CON["connect.rs: gateway + upstreams"]
    CON --> GW
    SC["stdio client"] -->|"mcpdef run"| STDIO["lib.rs: serve_stdio"]
    HC["HTTP client"] -->|"mcpdef up"| LIS["listener.rs: POST /mcp<br/>Origin, OAuth / mTLS, wire era"]
    STDIO --> GW["gateway.rs: dispatch"]
    LIS --> GW
    GW -->|"initialize, ping, server/discover, tools/list"| SELF["answered by the gateway"]
    GW -->|"resources, templates and prompts lists"| GATHER["gathered from each upstream,<br/>filtered by its allowlist"]
    GATHER --> TR
    GW -->|"tools/call, resources/read, prompts/get, completion/complete"| GATES["gates: allowlist, transforms, policy, RBAC,<br/>pins, injection scan, rate limit"]
    GATES --> TR["mcpdef-transport: stdio, Streamable HTTP, HTTP+SSE<br/>mcpdef-sandbox: wasm"]
    TR --> UP["upstream MCP servers"]
    GW --> LED["mcpdef-audit: hash-linked ledger"]
    LED --> OT["otel.rs: OTLP spans"]
    REL["reload.rs: SIGHUP or file change"] -.->|"new governance, whole or not at all"| GW
    GW --> MET["metrics.rs"]
    MET --> ADM["admin.rs: console and /metrics, own port"]
```

The gates live in `mcpdef-policy`, `mcpdef-pin`, `mcpdef-inspect` and
`mcpdef-ratelimit`. The order is fixed: the rate limit is checked after
authorization, so denied calls cannot use up an authorized caller's budget.

## Call flow

A governed `tools/call` over the HTTP listener. A denied call never reaches the
upstream, and both outcomes are recorded.

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant L as listener.rs
    participant G as gateway.rs
    participant Gates as gates
    participant U as upstream
    participant A as audit ledger

    Client->>L: POST /mcp tools/call
    L->>L: Origin check, then token or client certificate
    L->>L: wire era check (headers agree with _meta)
    L->>G: handle_from(message, caller)
    G->>Gates: allowlist, transforms, policy, RBAC, pins, injection, rate limit
    alt denied
        Gates-->>G: deny and rule
        G->>A: append (deny)
        G-->>Client: tool-execution error naming the rule
    else allowed
        G->>U: call, bounded by upstream_timeout_ms
        U-->>G: result
        G->>G: result transforms, then inspect (refuse or redact)
        G->>A: append (allow)
        G-->>Client: result (resultType complete on 2026-07-28)
    end
```

A list the gateway answers itself (`tools/list`, `server/discover`) takes the same
first four steps and then never leaves the gateway. Each is built from the
governance as it stood when the request arrived, in the era the request was
sent in.

## License

Apache-2.0. See the [workspace root](https://github.com/lucheeseng827/mcpdef) for the full project, docs, and the `ee/` governance-plane boundary.
