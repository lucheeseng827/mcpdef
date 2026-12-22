# mcpdef-conform

Probe an MCP server for what it does, without calling a tool.

Part of **[MCPdef](https://github.com/lucheeseng827/mcpdef)** — a fast, self-hostable,
single-binary MCP gateway & governance plane. This crate is one of the engine
crates; most users want the `mcpdef` binary, not this library directly.

## What it does

It opens a server over stdio or HTTP, once for each probe, and reports:

- which revisions it speaks: 2024-11-05, 2025-03-26, 2025-06-18 and 2025-11-25,
  each asked for with an `initialize`, and 2026-07-28 with `server/discover`;
- its handshake: whether it takes `initialize`, whether it serves requests that
  carry their own `_meta`, and over Streamable HTTP whether it requires the
  session it gives;
- its tool list: a digest of each tool, as `mcpdef pin` makes it, the keywords
  of each schema checked for the kind of value JSON Schema gives each, names
  two tools share or that fall outside the charset 2025-11-25 sets, tools with
  no description, and the annotations each claims, recorded as claims;
- its error discipline: what it answers an unknown method and a request that
  is not JSON-RPC 2.0, and whether it still serves after them.

It never sends `tools/call`. What it reports is what the server says of itself
and of its tools, not what a tool does when it is called.

## Usage

The `mcpdef conform` subcommand drives it. If you want it standalone:

```sh
cargo add mcpdef-conform
```

## License

Apache-2.0. See the [workspace root](https://github.com/lucheeseng827/mcpdef) for the full project, docs, and the `ee/` governance-plane boundary.
