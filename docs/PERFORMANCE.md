# MCPdef performance

What the gateway adds to a tool call, measured on a named machine. This page also gives the
bar the project holds itself to, row by row, met or not, where a
call's time goes, how long it takes from installing MCPdef to its first governed call, and how
to measure it yourself. Every number comes from
[`mcpdef-bench`](../crates/mcpdef-bench/README.md), except the profile in
[Where the time goes](#where-the-time-goes), the token's check timed on its own in
[Long runs](#long-runs), and the install times in
[The first governed call](#the-first-governed-call), which say how they were made. The harness
runs the real release binary in front of mock upstreams and checks every reply as well as
timing it.

## In short

0.6.0's gateway, on a 4-vCPU cloud VM. The client, the gateway and the upstream all run on that
one machine, with one client calling:

| Added to a call | allowed | allowed, with a bearer token checked | refused by the allowlist |
|---|---|---|---|
| static musl build, p50 | +81–94 µs | +111–119 µs | +4 to +10 µs |
| static musl build, p99 | +126–161 µs | +173–239 µs | −5 to +69 µs |
| glibc build, p50 | +75–92 µs | +90–117 µs | −1 to +5 µs |
| glibc build, p99 | +96–191 µs | +157–188 µs | −22 to +25 µs |

For scale, a direct call to the same upstream took 60–71 µs at the median and 104–147 µs at
p99. A refusal comes back about as fast as a direct call to the server would have.

Idle, fronting ten servers, the gateway holds 10.4 MiB resident (static musl) or
12.3–12.6 MiB (glibc). The release tarballs and the container image carry the static musl
build.

**The bar for an allowed call with cached keys is 500 µs added at p99, held from 0.6.0 to runs
of 30,000 calls. 0.6.0's gateway met it on both builds in each of its 21 long runs, over four
sessions on one VM within an hour: at most +363 µs, and +202–255 µs in the session whose
reports are committed.** The code did not move that tail: 0.5.0's, alternated with 0.6.0's,
measured alike. The host did. On the day 0.5.0's long runs were committed, a VM of the same
type put 0.5.0's glibc build at the bar or over it in two runs of three
([Long runs](#long-runs)).
[Where the time goes](#where-the-time-goes) says why the tail is hard to move from inside the
gateway.

**0.7.0 was measured beside 0.6.0 for that row alone**, since it changes a call's path in two
places: each tool's name carries its server's prefix, and a call checks for an upstream of its
caller's own. In four sessions on one VM on 1 December 2026, the two went over the bar, or did
not, together. In the quietest, each met it in every run, 0.7.0's code at +391–498 µs with a
token at p99 ([0.7.0's code beside 0.6.0](#070s-code-beside-060)). The table above and the
bar's other rows were not measured again for 0.7.0.

The bar's other four rows are met: refused calls and idle memory, above, and these two:

- **The fsync mode.** With `[gateway] audit_fsync` on, an answer means its audit record is on
  disk. The same call then costs another 0.29–0.37 ms at the median, and most of that is the
  disk's own `fdatasync`. This VM's disk is faster than the one 0.4.0's numbers came from,
  where the row was not met.
- **A fresh WASM instance.** One instance of a compiled component takes 19–20 µs at the
  median and 39–50 µs at p99, measured on the gateway after 0.4.0's build changes. The
  sandbox has not changed since.

**Another VM of this type, or another hour on the same one, measures differently, by more
than most changes do.** 0.4.0's numbers came from another VM of the same type. 0.4.0's own build, measured again on
the VM [the build changes](#the-build) were measured on, added 145–211 µs at the median and
261–584 µs at p99 to a call with a token, over 17 runs, where 0.4.0's VM had measured
225–294 µs and 901–1,444 µs. So each change is measured beside the build before it, in one
session, as [The build](#the-build) and [Long runs](#long-runs) were. The earlier reports stay
committed.

**From installing MCPdef to its first governed call** takes about 2 s from the release
tarball, nearly all of it the download: README.md's commands take 9–14 ms after it.
`cargo install mcpdef` takes four and a half minutes, compiling. From 0.5.0, `cargo binstall
mcpdef` installs the release binary instead.
[The first governed call](#the-first-governed-call) has the steps, and what they leave out.

## How it was measured

- **Machine.** A 4-vCPU cloud VM under Firecracker: an Intel Xeon Processor @ 2.10 GHz,
  15.7 GiB of memory, Linux 6.18. The host is shared, so a busy neighbour can move the tail,
  by more than most changes to MCPdef move it ([Long runs](#long-runs)).
- **Binaries.** Both builds are of 0.6.0's gateway as of `f8a2edf00`, and 0.5.0's
  (`872ff093e`) were measured beside them. One change to a call's path came after that commit,
  before the release, and was measured on its own ([Long runs](#long-runs)). Each
  used Rust 1.99.0 and the workspace's release profile: `opt-level = "s"` with Wasmtime's
  largest crates at `"z"`, LTO, one codegen unit, stripped.
  - **glibc** (`x86_64-unknown-linux-gnu`) is what a build from a checkout of the source gives
    on most Linux distributions. `cargo install mcpdef` is not that build: a crate from
    crates.io does not carry the workspace's profile, so cargo builds it with its own
    defaults, which this page does not measure.
  - **static musl** (`x86_64-unknown-linux-musl`) is what the release tarballs and the
    container image carry. It allocates with mimalloc ([The build](#the-build)).
- **Topology.** The harness's clients, the gateway and the mock upstream run on one machine.
  They talk HTTP over loopback, with no TLS. The upstream answers at once, so what is timed
  is the gateway, not a server.
- **What the gateway does on each call:**
  - checks the call against the server's tool allowlist;
  - forwards it over Streamable HTTP;
  - writes one record to the hash-linked audit ledger before it replies. The record is
    written and flushed to the operating system, not fsynced.

  No `[[policy]]` rules, rate limits, inline inspection, transforms or pins are configured.
- **The bearer token.**
  - `[gateway.auth]` is on, with the key set pinned in the config. The keys are in memory,
    as a fetched JWKS is once it is cached.
  - Each call carries an RS256 token signed with a 2048-bit key.
  - Every call's signature and claims are checked. MCPdef caches no validated token.
- **Calls.** Each measurement makes 300 warm-up calls and then 3,000 timed ones, at one
  client and at sixteen concurrent clients. A call counts only if its reply is the one the
  scenario expects. A gateway that got faster by answering wrongly shows up as errors. There
  were none.
- **"Added".** Take the gateway's percentile, and subtract the same percentile of a call
  straight to the same upstream, measured in the same run just before. The result is a
  difference of two percentiles, not a percentile of per-call differences.
  - A refused call never reaches an upstream. For it, "added" is how much longer the refusal
    took than the direct call. A negative number means the refusal was quicker.
- **Ranges.** In one session, each build ran three times in full (`mcpdef-bench run`,
  without `--quick`) and three times long (`--long`, [Long runs](#long-runs)). 0.6.0's builds
  and 0.5.0's alternated run by run, the order turning each round. Each number here is the
  range over those three runs. No run was discarded.
- **The fsync row.** The ledgers lived on the VM's root filesystem: ext4 on a virtio disk
  that reports a write-back cache, so each `fsync` reaches the host.

## Where the time goes

This section's numbers do not come from `mcpdef-bench` alone. The gateway was built with
timers around each step of a call, which no release carries, and run under the harness three
times, with one client, on a VM of the type above. It was the build from before
[the build changes](#the-build) (`opt-level = "z"`).

| Step of an allowed call | p50 | p99 |
|---|---|---|
| Checking the request before the gateway step: its origin, the in-flight cap, parsing it | 1 µs | 8–13 µs |
| With a bearer token, checking it: decoding it, its RS256 signature, its claims | 42–45 µs | 85–102 µs |
| The gateway step, from the allowlist to the ledger record | 104–111 µs | 241–329 µs |
| of which the call to the upstream, until its answer | 87–94 µs | 210–279 µs |
| of which writing the ledger record | 9–13 µs | 33–44 µs |

The token's row comes from the runs with a token, the others from the runs without one. The
timers cover the 300 warm-up calls too. In the runs with a token they kept 2,073–2,537 of
the 3,300 calls, since their last second was not written out before the gateway stopped.

What follows from it:

- **The gateway's own work is small.** At the median it is about 18 µs for an allowed call,
  and about 65 µs with a bearer token, most of that the signature.
- **The rest of what it adds is a second HTTP round trip.** A direct call makes one, from
  the client to the upstream. A call through the gateway makes two: the client's to the
  gateway, then the gateway's to the upstream. On this VM such a round trip takes about
  80 µs at the median, which is about what the gateway adds beyond its own work.
- **The tail is in the round trips too.** The gateway's call to the upstream took
  210–279 µs at p99, where the harness's own call to the same upstream, in the same runs,
  took 174–185 µs. The gateway's own steps stay under about 45 µs at p99, the token's check
  aside. The likely reason is the VM's: a vCPU with nothing to run halts, and waking a
  thread on it goes through the hypervisor.

So the code the gateway runs can buy back only a part of the tail. These were tried, and
not taken:

- **One worker thread instead of one per vCPU** (`TOKIO_WORKER_THREADS=1`). In one session
  it took an allowed call's p99 from 240 to 116 µs. In a second, alternating with the
  default, the difference was inside the runs' own spread, and sixteen clients got 40 %
  fewer calls with a token through. The runtime keeps a thread per vCPU.
- **`opt-level = 3`.** It took 43 µs off a call with a token at the median, where
  [the build](#the-build) takes 16–45 µs off, for a binary 64 % bigger. The bench gate
  allows 10 %.
- **Caching validated tokens.** It would take most of the token's 42–45 µs off a call that
  repeats a token. MCPdef checks every call's signature and claims instead, and this page's
  numbers include that check.
- **`TCP_NODELAY` on the listener's connections.** axum leaves Nagle's algorithm on for a
  connection the listener accepts. The gateway's own connections to an upstream have it off,
  as reqwest makes them. Turning it off on the listener's side too, in alternating long runs
  of 0.6.0's gateway, left a call with a token at +274–364 µs at p99, where the same code without
  it added +260–339 µs. Each side writes a message in one go, and the client sends its next
  request only once it has the answer, so Nagle has nothing to hold back.

## The build

Two changes to how the release is built. Each was measured against the build before it, on
a VM of the type above, in alternating runs with one harness.

**The optimization level.** The release was built at `opt-level = "z"`, the smallest. It is
now built at `"s"`, except for Wasmtime's compiler, parser and WASI, which stay at `"z"`.
They are about half of the code the binary links, and on a call's path only when its
server runs in the sandbox.

| glibc gateway, built at | allowed, added p50 | with a token, added p50 | with a token, calls a second, sixteen clients | binary |
|---|---|---|---|---|
| `"z"` | 119 µs | 205 µs | 12,568 | 13.7 MB |
| `"s"`, Wasmtime's largest crates at `"z"` | 100 µs | 160 µs | 12,874 | 14.3 MB, +4.6 % |

These are medians of seven runs each. Over four such sessions, the change took 16–45 µs
off a call with a token at the median, and 3–19 µs off one without. At p99 it moved less
than the runs' own spread, except in the longer runs, where a call with a token went from
+547–598 µs to +495–529 µs. `"s"` for every crate would make the binary 12 % bigger, and
`opt-level = 3` 64 % bigger. The bench gate fails a binary that grows by more than 10 %.

**The static build's allocator.** A static musl build allocated with musl's own allocator.
It now allocates with [mimalloc](https://github.com/microsoft/mimalloc). Other builds keep
the system's.

| static musl gateway, at `"s"`, allocating with | allowed, added p50 | with a token, added p50 | calls a second, sixteen clients: allowed, with a token | resident, idle |
|---|---|---|---|---|
| musl's allocator | 162 µs | 276 µs | 8,560, 7,696 | 7.7 MiB |
| mimalloc | 123 µs | 197 µs | 17,285, 14,489 | 8.6–8.7 MiB |

These are medians of seven runs each. With musl's allocator, the static build was the slower
of the two, and with sixteen clients it got about half as many calls through as the glibc
build. With mimalloc it gets more through than the glibc build does.

mimalloc is built without transparent huge pages, by its `no_thp` feature:

- **With them,** on a kernel that hands them out when a program asks (`madvise`, as on this VM
  and on Ubuntu), an idle gateway held 17–19 MiB, 2 MiB at a time.
- **On a kernel set to `always`,** they come back anyway: 19.2 MiB idle, in a run with this
  VM switched to `always`, where the build before the changes, on musl's allocator, held
  10.3 MiB. `MIMALLOC_ALLOW_THP=0` turns them off for the gateway's process, and for the
  processes it starts: 8.6 MiB.

On the glibc build, mimalloc made little difference with one client, 5–8 µs at the median.
With sixteen it got 12–25 % more calls through, for 1 MiB more resident. The glibc build
keeps glibc's allocator.

## Sixteen clients

With sixteen clients, the clients, the gateway and the upstream all compete for four vCPUs.
These numbers therefore say as much about the machine as about the gateway. They are
published because contention is where a regression in locking or allocation shows first.

| | glibc build | static musl build |
|---|---|---|
| Allowed, added p50 | +505–653 µs | +319–346 µs |
| Allowed, added p99 | +1.16–1.69 ms | +1.23–1.32 ms |
| Allowed, calls per second through the gateway | 16,600–18,700 | 22,500–22,600 |
| Allowed with a bearer token, added p50 | +751–850 µs | +479–610 µs |
| Allowed with a bearer token, added p99 | +1.61–2.04 ms | +1.91–2.14 ms |
| Allowed with a bearer token, calls per second | 13,500–15,000 | 16,100–18,100 |
| Refused, calls per second | 33,300–40,200 | 32,500–34,500 |

Direct calls to the upstream ran at 48,400–59,800 a second.

## Memory and isolation

| | glibc build | static musl build |
|---|---|---|
| Resident, idle, fronting 10 servers, console on | 12.3–12.6 MiB | 10.4 MiB |
| of which anonymous (heap and stacks) | 1.5 MiB | 2.1–2.2 MiB |
| Resident after 1,000 calls | 13.6–13.9 MiB | 11.9–12.1 MiB |

These figures are for the gateway process alone. The ten stdio servers it starts run as
processes of their own and are not counted. The rest of the resident set is file-backed,
mostly the executable's own pages.

0.6.0's gateway holds more than 0.5.0's, measured beside it: 0.5–0.9 MiB more idle on glibc
and 0.5 MiB more on the static build, nearly all of it file-backed, since its binary is 4 %
bigger. After 1,000 calls the difference is 0.9–1.4 MiB, of which 0.2–0.8 MiB is anonymous.

**Isolation.** In this test, one of 20 upstreams takes 5 s to answer. Eight clients call
the other 19. Their p99 was 0.91–1.10 times what it was with nothing slow in flight. That
holds over HTTP and over stdio, on both builds. A ratio of 1 means the slow server holds no
one up. A gateway that queues calls behind a slow one shows a ratio in the thousands: the
gateway before calls ran concurrently measured 1,515× over HTTP and 2,190× over stdio.

## The first governed call

How long it takes from installing MCPdef to its first governed call: a call MCPdef judged and
its ledger holds. The person already runs an MCP server in Claude Code, and follows
[README.md](../README.md). The project's bar is under a minute.

| On a 4-vCPU cloud VM (Intel Xeon @ 2.80 GHz) | Time |
|---|---|
| Installing from the release tarball: downloading 6.1 MB, checking its SHA-256, unpacking it | 0.97–1.89 s |
| *or* `cargo install mcpdef --locked`, with nothing in cargo's cache | 268.6 s |
| Then, through the gateway: `mcpdef up`, `mcpdef connect claude-code --write --replace`, and the client's first call | 8.8–11.7 ms |
| *or* through a hook: `mcpdef import --out mcpdef.toml`, `mcpdef hook install --config mcpdef.toml --write`, and the hook before the first MCP tool call | 9.3–13.6 ms |

The install rows are 0.4.0's, the newest release, and the command rows the gateway's after
it: 0.4.0 has no `mcpdef up` without a config, so the rows are not yet one procedure. The
commands' times are the static musl build's, which the tarball carries. The glibc build
took 10.4–14.3 ms through the gateway and 11.7–17.6 ms through a hook. On a GitHub-hosted
runner with two vCPUs (AMD EPYC 7763), the tarball took 0.7 s, `cargo install` 501.2 s, and
the commands 6.5–7.0 ms through either path.

**From the release tarball, the machine's share of the minute is about 2 s. From
`cargo install` it is four and a half minutes, so that way in cannot meet the bar, however
fast the person is.** Homebrew installs the same tarball, after updating itself, and from 0.5.0
so does `cargo binstall mcpdef`: the crate names the release archives in its
`[package.metadata.binstall]`. The container
image runs MCPdef as a service, not as this start, and is not timed.

- **The gateway, step by step.** `mcpdef up`, in a project with no `mcpdef.toml`, writes one
  that fronts the server Claude Code runs there, and is ready in 4.3–5.6 ms. `mcpdef connect
  claude-code --write --replace` points Claude Code at the gateway and takes the server out of
  `.mcp.json`: 2.7–4.0 ms. The client's `initialize`, `tools/list` and first `tools/call`
  through the gateway: 1.9–2.8 ms.
- **The hook, step by step.** `mcpdef import --out mcpdef.toml`: 2.5–4.5 ms. `mcpdef hook
  install --config mcpdef.toml --write`: 2.6–5.8 ms. The hook Claude Code runs before the first
  MCP tool call, from its start until it lets the call through: 4.2–5.0 ms.
- **`cargo install`** fetched the crates.io index and 286 crates, 28 MB, and compiled 267 of
  them on the VM's four vCPUs, with cargo's own release profile. Compiling took nearly all of
  its 268.6 s.

How it was measured:

- **The commands.** `mcpdef-bench first-call` ran both paths ten times with each build, each
  time from a home directory and a project of its own. The project's `.mcp.json` runs the
  harness's stdio mock. The home's `.claude.json` says Claude Code was told to run it there, as
  `mcpdef up` asks before it fronts a server that only a directory's own files name.
- **The client.** The harness stands in for Claude Code. Its client calls the URL in the entry
  `connect` wrote. It runs the hook `hook install` wrote through `sh`, with the event Claude Code
  sends.
- **A call counts** once its record is in the ledger and `mcpdef audit verify` passes: through
  the gateway, once it is answered as the mock answers it; through a hook, once the hook lets
  it through.
- **Which versions.** The commands are those of the gateway after 0.4.0, as this page's other
  numbers are: 0.4.0, the newest release, has no `mcpdef up` without a config. The install times
  are 0.4.0's: its tarball three times, and `cargo install` once, from an empty cargo home. The VM
  reaches the network through a proxy.

What it leaves out:

- **The person.** Reading, typing two commands, and a second shell for `connect` while `up`
  runs.
- **The client.** Claude Code reads a new server or hook when it starts. It asks before it uses
  a server that is new in `.mcp.json`, and the gateway's entry is one.
- **Through a hook, the call itself.** Once the hook lets a call through, the client makes it
  to the server itself, with MCPdef not in its path, so it takes what it would take without
  MCPdef.
- **A real server's start.** The mock answers at once. `mcpdef up` starts each server it fronts
  before it is ready, so a server that takes seconds to start adds those seconds. One that `npx`
  or `uvx` fetches the first time it runs is such a server.
- **Other networks.** The tarball is 6.1 MB, and `cargo install` fetches 28 MB.

## The bar

The bar measures p99 added overhead, except for the memory row. It is the project's own
bar. The rows MCPdef does not meet are listed as not met, not left out.

| Path | Bar | glibc build | static musl build | Status |
|---|---|---|---|---|
| Allowed `tools/call`, cached keys, ledger record flushed without fsync | < 500 µs, over 30,000 calls | +211–255 µs | +202–240 µs | **Met** on both builds, in each of the 21 long runs measured for 0.6.0's release. 0.6.0's code measures as 0.5.0's does, and on the day 0.5.0's long runs were committed, a VM of this type put its glibc build at the bar or over it in two runs of three: the margin is the host's as much as MCPdef's ([Long runs](#long-runs)). On 1 December 2026, 0.7.0's code and 0.6.0 met it in each run of a quiet session, and both went over it in noisier ones ([0.7.0's code beside 0.6.0](#070s-code-beside-060)) |
| The same, with an fsync per ledger record | < 3 ms | +0.73–0.91 ms | +0.82–1.00 ms | **Met** on this VM's disk |
| Refused call | < 100 µs | −22 to +25 µs | −5 to +69 µs | **Met** |
| Cold instantiation of a WASM component | < 1 ms | 39–50 µs | 55–63 µs | **Met** |
| Resident memory, idle, 10 servers fronted | < 30 MB | 12.3–12.6 MiB | 10.4 MiB | **Met** |

- **First row.** Over 30,000 calls, MCPdef adds 111–120 µs to that call at the median on
  glibc and 112–119 µs on the static build.
  - The p99 of 3,000 calls moves from run to run by more than the build changes moved it,
    so from 0.6.0 the row is held to runs of 30,000 calls. Over 3,000 calls, in the same
    session, the call added +157–188 µs at p99 on glibc and +173–239 µs on the static build.
    In an earlier session that hour, one 3,000-call run of the glibc build added +623 µs.
  - Most of that tail is the second round trip's and the VM's, not the gateway's own work
    ([Where the time goes](#where-the-time-goes)).
- **Second row.** With `[gateway] audit_fsync` on, each ledger record is `fsync`ed before the
  answer.
  - At the median that adds 0.41–0.46 ms to the call, 0.29–0.37 ms more than the same call
    without it.
  - Most of it is the disk's. On a VM of this type, a bare `write` and `fdatasync` of one
    ledger line, once a millisecond as the single client's calls arrive, takes 0.31–0.34 ms
    at p50 and 0.92–1.13 ms at p99 by itself. On the VM 0.4.0's numbers came from, the same
    took 0.42 ms and 3.6 ms, and the row was not met there. The row belongs to the disk as
    much as to MCPdef.
  - With sixteen clients, the `fsync`s overlap and share the disk's time. The gateway still
    answers 7,900–8,700 calls a second, against 13,500–18,100 without the mode.
- **Fourth row.** `mcpdef-sandbox` compiles a component once: 463–518 ms (glibc) for the
  201 KiB `echo` fixture. Each instance after that gets a store, a memory and a WASI context
  of its own.
  - Each instance takes 19–20 µs at p50 and 39–50 µs at p99. The first one after compiling
    takes 156–189 µs.
  - Dropping an instance is not timed.
  - This is measured in the harness's own process, through the sandbox's API. The gateway
    itself still makes one instance per server, when it starts the server, and reuses it.
    So the row says what a fresh instance per session, or per call, would cost.
  - The static column was measured before the build changes, on the VM 0.4.0's numbers came
    from, with the harness itself built static. The crates the sandbox runs in stay at
    `"z"`.
  - The row was not measured again for 0.6 or 0.7. Its numbers are those of the gateway
    after 0.4.0's build changes: `mcpdef-sandbox` has not changed since, and Wasmtime only by
    patch releases on its 36 line, 36.0.18 to 36.0.25.

## Long runs

The bar's first row is a p99, and the p99 of 3,000 calls sits at the edge of their slowest
1%: 30 calls. Between runs of one binary it moves by more than [the build changes](#the-build)
moved it. A long run (`mcpdef-bench run --long`) times 30,000 calls from one client, so its
slowest 1% is 300. From 0.6.0, the first row is held to long runs: under 500 µs in each of
three runs of each build.

0.6.0's gateway and 0.5.0's, three long runs of each build, in the session that measured this
page's other numbers, alternating builds and versions:

| Added to a call, one client | 0.6.0, glibc | 0.6.0, static musl | 0.5.0, glibc | 0.5.0, static musl |
|---|---|---|---|---|
| allowed, p50 | +77–91 µs | +81–96 µs | +78–87 µs | +83–86 µs |
| allowed, p99 | +135–244 µs | +132–148 µs | +124–157 µs | +120–145 µs |
| allowed with a bearer token, p50 | +111–120 µs | +112–119 µs | +108–114 µs | +114–119 µs |
| allowed with a bearer token, p99 | **+211–255 µs** | **+202–240 µs** | +187–349 µs | +216–272 µs |

For scale, a direct call to the same upstream took 67–72 µs at the median and 129–157 µs at
p99.

- **The first row is met on both builds.** Each of 0.6.0's six runs here stayed under 500 µs.
  So did each of its 15 long runs in three more sessions on the same VM, all four within
  about an hour, the slowest at +363 µs.
- **The code did not move the tail.** One of those sessions alternated 0.5.0's gateway, 0.6.0's
  and four points between them, glibc builds, three long runs each. With a token, the points
  added +219 to +357 µs at p99, 0.5.0's +258 to +329 µs, with no step between any two of them
  past the runs' own spread. 0.6.0's changes neither bought this margin nor spent it.
- **The host moved it.** In the three sessions that ran it, 0.5.0's code added +187 to +567 µs
  with a token at p99, and went over the bar once. On the day its long runs were committed, a
  VM of the same type measured it at +461–529 µs, and its glibc build at the bar or over it in
  two runs of three. A busy neighbour on the host moves this tail by more than MCPdef's code
  has. An hour noisier than these could put 0.6.0's gateway at the bar.
- **So a change to a call's path is measured beside the code before it, in one session.**
  Build both, and alternate them run by run, as these sessions did. A report from another day
  is no baseline for it.
- **With a token, the tail grows by more than the check takes, by an amount that moves with
  the host.** In each run here, through the gateway, a call with a token took 17–38 µs longer
  than one without at the median, about what the check costs: timed alone in one process,
  30,000 times, the check of the harness's token took 21 µs at the median and 36–38 µs at
  p99, the RS256 signature 18–19 µs and 32–34 µs of it, on a VM of another type, an Intel
  Xeon @ 2.30 GHz. At p99 the difference was 0–196 µs here, and 161–292 µs on the day 0.5.0's
  runs were committed. The two calls are timed one after the other, seconds apart, so the
  difference of their p99s carries the difference between those two stretches of the host.
- **0.6.0 as tagged.** One change reached a call's path after `f8a2edf00`: an unset
  `upstream_timeout_ms` became five minutes, which puts a timer on each call where there was
  none. In a session of its own, glibc builds, six alternating long runs of each, the tagged
  release added +261–341 µs with a token at p99 and `f8a2edf00` +237–319 µs; at the median,
  +139–151 µs and +134–159 µs. Neither moved past the other's spread, and the row held in every
  run. Those reports are not committed.
- **How they were built.** Each version's code, with Rust 1.99.0 and the workspace's release
  profile, as the release builds it: the static build for `x86_64-unknown-linux-musl` with
  `musl-gcc`, on mimalloc. 0.6.0's harness measured both versions. Each long run took about
  20 s.
- **Every run here is committed,** since the row holds each run to the bar:
  `0.6.0-long-glibc-1.json` to `-3.json` and `0.6.0-long-static-musl-1.json` to `-3.json`,
  and 0.5.0's beside them, `0.5.0-beside-0.6.0-long-glibc-1.json` to `-3.json` and
  `0.5.0-beside-0.6.0-long-static-musl-1.json` to `-3.json`, in
  `crates/mcpdef-bench/baselines/`. The other three sessions' reports are not. 0.5.0's own
  long runs, from the day they were committed, stay: `0.5.0-long-glibc-1.json` to `-3.json`
  and `0.5.0-long-static-musl-1.json` to `-3.json`.
- **Earlier long runs,** of the gateway as of [the build changes](#the-build), measured
  +440–675 µs (static musl) and +495–529 µs (glibc) with a token. The builds before those
  changes measured +751–813 µs and +547–598 µs.

### 0.7.0's code beside 0.6.0

0.7.0 changes a call's path in two places. Each tool's name carries its server's prefix by
default, which the gateway takes off before it routes the call. And a server may keep an
upstream for each caller, which the gateway checks for on each call. Both were measured beside
0.6.0 as tagged, on 1 December 2026, on a VM of the same type: 0.7.0's code as of
`fbe673e22`, before its version bump, three long runs of each build beside 0.6.0's,
alternating builds and versions. 0.7.0's harness drove both. It writes
`tool_namespace = "prefix"`, so both gateways list and route the same names, and its server is
shared, so each call takes the shared path.

The last of four sessions within half an hour:

| Added to a call, one client | 0.7.0's code, glibc | 0.7.0's code, static musl | 0.6.0, glibc | 0.6.0, static musl |
|---|---|---|---|---|
| allowed, p50 | +108–120 µs | +112–127 µs | +104–118 µs | +120–135 µs |
| allowed, p99 | +198–272 µs | +223–246 µs | +199–221 µs | +207–313 µs |
| allowed with a bearer token, p50 | +184–196 µs | +176–210 µs | +176–202 µs | +198–215 µs |
| allowed with a bearer token, p99 | **+393–448 µs** | **+391–498 µs** | +369–437 µs | +401–460 µs |

For scale, a direct call to the same upstream took 87–97 µs at the median and 174–222 µs at
p99.

- **The first row is met by 0.7.0's code on both builds, in each run of this session,** and by
  0.6.0 beside it. The margin is thinner than in the session above: +498 µs at most.
- **0.7.0's changes did not move the tail.** In each of the four sessions, the two versions
  went over the bar, or did not, together. Their ranges overlapped in each row of each session
  but two, the allowed call's p99 on glibc in the first and on static musl in the third, and in
  both 0.7.0's code was the faster:
  - in the first, every run of every build went over it with a token, at +580 to +2,562 µs;
  - in the second, 7 runs of 12 did, all in its first two rounds;
  - in the third, one run of three of each build did, at +504 to +565 µs;
  - in the fourth, above, none did.
- **The host moved it, by more than the time it was seen to take.** Around each run,
  `/proc/stat` gave the share of the VM's time its host took (steal): 1.0–3.1 % in the second
  session's first two rounds, and 0.4–1.0 % in each run after them, the third session's
  included. Even in the quietest runs the host was slower than in the session above. In a
  session of its own between the third and the fourth, glibc builds, three long runs each,
  0.6.0's own harness drove 0.6.0 as its numbers above were measured, with tool names as
  served: +195–221 µs with a token at the median, where the session above has +111–120 µs,
  and direct calls of 87–93 µs, where it has 67–72 µs. One of its runs went over the bar, at
  +622 µs.
- **Prefixed tool names cost nothing measurable.** In that session, 0.7.0's harness drove the
  same 0.6.0 build with prefixed names, at +180–209 µs with a token at the median, and 0.7.0's
  code at +178–198 µs.
- **The binary grew by 2 %:** from 15,080,952 to 15,414,696 bytes on glibc (+2.2 %), and from
  15,342,576 to 15,666,224 on static musl (+2.1 %). The bench gate fails a binary that grows by
  more than 10 %.
- **Every run of the fourth session is committed:** `0.7.0-long-glibc-1.json` to `-3.json`,
  `0.7.0-long-static-musl-1.json` to `-3.json`, `0.6.0-beside-0.7.0-long-glibc-1.json` to
  `-3.json` and `0.6.0-beside-0.7.0-long-static-musl-1.json` to `-3.json`, in
  `crates/mcpdef-bench/baselines/`. The other sessions' reports are not. Each report's
  `mcpdef_version` reads 0.6.0, for 0.7.0's code too, since it was built before its version
  bump, as 0.6.0's own long runs read 0.5.0. Their `commit` tells them apart: `fbe673e22` and
  `8d5a8e9fc`.

### A call to a per-caller server

A server set `isolation = "per-caller"` gives each caller an upstream instance of its own,
and a call goes to its caller's instance. Measured on 22 December 2026, on a 4-vCPU VM of
the same kind (an Intel Xeon Processor @ 2.30 GHz), with Rust 1.97.0: 0.7.0's code as of
`f235cb454`, three long runs of each build, alternating builds. Each run timed three calls one
after another, all with the harness's `allowed-bearer-per-caller` scenario added:

- the allowed call, with no token;
- the allowed call with a token, to a shared server: the bar's first row;
- the same call with a token, to a per-caller server, as one caller, whose instance the
  warm-up opened. Its upstream is the same mock, giving each `initialize` a session, as a
  per-caller HTTP server needs.

| Added to a call, one client | glibc | static musl |
|---|---|---|
| allowed, p50 | +88–104 µs | +104–110 µs |
| allowed, p99 | +150–213 µs | +118–175 µs |
| allowed with a bearer token, shared server, p50 | +132–153 µs | +139–155 µs |
| allowed with a bearer token, shared server, p99 | **+178–274 µs** | **+250–303 µs** |
| allowed with a bearer token, per-caller server, p50 | +169–230 µs | +192–226 µs |
| allowed with a bearer token, per-caller server, p99 | +267–549 µs | +252–578 µs |

For scale, a direct call to the same upstream took 73–86 µs at the median and 135–260 µs at
p99. The host took 0.07–0.29 % of the VM's time around each run (steal, from `/proc/stat`):
a quiet session, quieter than any in [0.7.0's code beside 0.6.0](#070s-code-beside-060).

- **A call to a per-caller server costs 43–83 µs more at the median than the same call to a
  shared one,** measured as the gateway's median of each, in each run of each build: 255–311 µs
  against 212–230 µs. It held in each of six runs in one quiet session, which points to the
  path rather than the host, though one session cannot rule the host out. Where it goes has
  not been looked into.
- **Its tail is looser, and went over 500 µs in two runs of six:** +549 µs on glibc in the
  second round, +578 µs on static musl in the first. The shared call, measured minutes apart
  in the same runs, stayed at +303 µs or under. The bar's first row is the shared call, and it
  held in every run. A per-caller call is not held to it, and in a session as quiet as this
  one did not always meet it.
- **A caller's first call opens its instance first,** and took 1.16–1.40 ms at the median,
  1.32–1.57 ms at p90 and 2.62 ms at the most, over 32 new callers in each run. For an HTTP
  server that is a session opened for the caller, and then the call. A stdio server's first call
  starts a process, which was not measured.
- **Each run checked the ledger, as the harness then did:** it recorded 33 upstream openings
  for 33 callers, or the run would have failed. That check counted openings, and did not tie
  each to its caller; the harness now does, and requires one under each caller. The runs here
  were made before that, so they show 33 openings, not which caller each was for.
- **Every run is committed:** `0.7.0-per-caller-long-glibc-1.json` to `-3.json` and
  `0.7.0-per-caller-long-static-musl-1.json` to `-3.json`, in `crates/mcpdef-bench/baselines/`.
  Each report's `mcpdef_version` reads 0.6.0, since 0.7.0's version is not yet bumped. The
  0.7.0 builds' binaries were 15,462,560 bytes on glibc and 15,719,344 on static musl.

## What these numbers do not cover

- **TLS.** The listener served plain HTTP on loopback. TLS adds a handshake on each new
  connection and encryption on each message.
- **The rest of the governance step.** No policy rules, rate limits, inline inspection,
  transforms or pins were configured. Each one adds its own work to the calls it applies to.
- **Real servers and real networks.** The mock upstream answers at once, over loopback. A
  real server's own latency, often milliseconds to seconds, comes on top. That makes the
  gateway's share of the total smaller.
- **Other disks.** The fsync row belongs to this VM's disk. A laptop's NVMe drive, a network
  volume or a disk without a write cache will each give a different number.
- **A call into a WASM server.** Making an instance is measured; running a call in one is not.
- **A call to a per-caller stdio server, and many callers at once.** [A call to a per-caller
  server](#a-call-to-a-per-caller-server) measured one caller's calls to an HTTP server, and
  new callers' first calls to it, one after another. A stdio server's first call starts a
  process, and many callers calling at once each to their own instance were not measured.
- **A build from crates.io.** `cargo install mcpdef` builds with cargo's default release
  profile, not the workspace's.
- **Other machines, and other hours.** Absolute numbers belong to the machine they were
  measured on, as the difference from 0.4.0's VM shows, and to the hour: on one VM, the same
  code's tail moved by hundreds of microseconds between sessions an hour apart
  ([Long runs](#long-runs)). To compare two machines, use ratios measured within one run, as
  `mcpdef-bench compare` does.

## Run it yourself

From a checkout of the source:

```sh
cargo build --release --locked -p mcpdef -p mcpdef-bench --features mcpdef-bench/wasm
./target/release/mcpdef-bench run --out glibc.json --note "what this machine is"
```

The `wasm` feature links the sandbox into the harness, for `wasm-instantiate`. Leave it out
to skip that scenario and build without Wasmtime. A full run takes about three minutes. It writes the JSON report to the `--out` file and prints
the Markdown report. To measure the static musl build as well:

```sh
# needs musl-gcc as well: the musl-tools package on Debian and Ubuntu
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked -p mcpdef --target x86_64-unknown-linux-musl
./target/release/mcpdef-bench run --mcpdef target/x86_64-unknown-linux-musl/release/mcpdef \
    --out musl.json --note "static musl build"
```

The bar's first row is held to long runs: 30,000 calls from one client, of the allowed call
with and without a token, about 20 s each. Run each build three times, alternating
builds, as [Long runs](#long-runs) did. A run in which a call did not come back as expected
exits 1, and the loop stops there. To measure a change, build the code before it too, and
alternate the two in the same loop:

```sh
for run in 1 2 3; do
  ./target/release/mcpdef-bench run --long --out "glibc-long-$run.json" || break
  ./target/release/mcpdef-bench run --long --mcpdef target/x86_64-unknown-linux-musl/release/mcpdef \
      --out "musl-long-$run.json" || break
done
```

To compare reports from the same machine and session, for example before and after a
change:

```sh
./target/release/mcpdef-bench compare --baseline before.json --current after.json \
    --require-comparable
```

To time README.md's commands to the first governed call, through the gateway and through a
hook, with the `mcpdef` beside the harness or the one `--mcpdef` names:

```sh
./target/release/mcpdef-bench first-call --runs 10 --out first-call.json
```

It needs port 7878 free: `mcpdef up` with no config listens there.

## How a change is held to it

In CI, every pull request that changes the engine is measured against the code it changes.
One job on one runner does this:

1. It builds the release `mcpdef` at the pull request's base and at its merge result.
2. It measures both with the merge result's harness, twice each and alternating: base, head,
   base, head.
3. It judges each metric on its best run on each side, since what disturbs a run only ever
   makes it slower. A ratio of the gateway over a direct call is judged by its parts: the
   gateway's best percentile over the direct call's best. A run whose direct calls were
   slowed would otherwise read a low ratio for a gateway that was no faster.
4. It fails the pull request if any of these happens:
   - a ratio regresses past its tolerance (the tolerances, and the run-to-run swing they were
     set from, are in the [harness's README](../crates/mcpdef-bench/README.md)). The
     16-client p99 ratios' tolerance is 100 %: on the gate's runner, two vCPUs shared by the
     clients, the gateway and the upstream, it moved by up to 83 % between runs of unchanged
     code;
   - idle resident memory exceeds 30 MB;
   - a slow neighbour's p99 ratio exceeds 1.5;
   - the release binary grows by more than 10 %;
   - a call in a run, on either side, did not come back as expected.

All four runs come from the same runner, minutes apart, so the runner's speed cancels out.
The gate compares each change with the code before it, not with this page. A CI runner is
not the machine above. A change that is slower but within tolerance still passes.

The same job then runs `mcpdef-bench first-call` with the merge result's build. It fails the
pull request when a path takes longer than 60 s, or when a command does not do what README.md
says it does.

## The reports behind this page

The median full run of each build is committed, 0.6.0's and 0.5.0's beside it. Each report
holds every percentile, the machine and the run's parameters. All are in
`crates/mcpdef-bench/baselines/`:

- `0.6.0-glibc.json` and `0.6.0-static-musl.json`, every row but the WASM one
- `0.5.0-beside-0.6.0-glibc.json` and `0.5.0-beside-0.6.0-static-musl.json`, 0.5.0's builds in
  the same session
- `release-build-glibc.json`, the gateway after 0.4.0's build changes, with the WASM row's
  glibc column, and `wasm-instantiate-static-musl.json`, its static column, with the harness
  itself built static, since the sandbox runs in the harness

The median run is the one whose added p99 for an allowed call with a token, with one client,
was the middle of the three.

[Long runs](#long-runs)' runs are committed whole: 0.6.0's and 0.5.0's from the session above,
0.5.0's from the day they were committed, and 0.7.0's code's with 0.6.0's beside them, as
[0.7.0's code beside 0.6.0](#070s-code-beside-060) lists.
[The first governed call](#the-first-governed-call)'s ten runs of each build are too:
`first-call-static-musl.json` and `first-call-glibc.json`.

Earlier reports stay committed for the record: `release-build-static-musl.json`, the static
gateway after 0.4.0's build changes; 0.4.0's, from the VM its numbers came from,
`0.4.0-glibc.json` and `0.4.0-static-musl.json`; and the fsync and WASM rows' first
measurements, `audit-fsync-and-wasm-glibc.json` and `audit-fsync-static-musl.json`.
