// SPDX-License-Identifier: Apache-2.0
//! The report: what was run, where, and what came out — as JSON for machines and
//! as Markdown tables for people (and for a CI job summary).

use crate::stats::Summary;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Bumped when a field changes meaning; `compare` refuses to mix schemas.
pub const SCHEMA: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub generated_at_unix: u64,
    /// First line of `mcpdef version` for the binary that was measured.
    pub mcpdef_version: String,
    pub commit: Option<String>,
    pub note: Option<String>,
    pub machine: Machine,
    pub params: Params,
    pub scenarios: Scenarios,
}

/// Where the numbers came from. Two reports are only compared when these match.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Machine {
    pub os: String,
    pub arch: String,
    pub cpus: usize,
    pub cpu_model: Option<String>,
    pub mem_total_kb: Option<u64>,
}

/// How hard and how long each scenario pushed. Part of comparability too: a quick
/// run and a full one measure different things.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Params {
    pub quick: bool,
    /// A long run: ten times a full run's timed calls, from one client. Absent
    /// from the reports of other runs, and of runs made before it was an option.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub long: bool,
    /// Unmeasured calls before each measured run. The slow-neighbour scenario
    /// makes at least twice as many as it has clients.
    pub warmup: usize,
    /// Measured calls per allowed / denied run.
    pub requests: usize,
    /// Client counts the allowed / denied runs step through.
    pub concurrency: Vec<usize>,
    /// How long the slow neighbour takes to answer.
    pub slow_ms: u64,
    pub neighbour_upstreams: usize,
    /// Clients calling the fast upstreams in the slow-neighbour scenario. The
    /// slow neighbour's own caller is one more.
    pub neighbour_concurrency: usize,
    /// How long the fast calls run with no slow call in flight.
    pub neighbour_alone_ms: u64,
    /// How long the fast calls run beside the slow one.
    pub neighbour_beside_ms: u64,
    pub idle_upstreams: usize,
    pub idle_load_requests: usize,
}

/// How long a run is. A full run is what every table in docs/PERFORMANCE.md
/// comes from, a quick run is sized for CI, and a long run times ten times a
/// full run's calls, for the bar's first row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Quick,
    Full,
    Long,
}

impl Size {
    /// The size `--quick` and `--long` ask for: quick wins, as a CI-sized run
    /// is the one that must stay short.
    pub fn of(quick: bool, long: bool) -> Size {
        match (quick, long) {
            (true, _) => Size::Quick,
            (false, true) => Size::Long,
            (false, false) => Size::Full,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Size::Quick => "quick",
            Size::Full => "full",
            Size::Long => "long",
        }
    }
}

impl Params {
    /// The size of run these are the parameters of.
    pub fn size(&self) -> Size {
        Size::of(self.quick, self.long)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Scenarios {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<Allowed>,
    /// The allowed call again, through a gateway that checks a bearer token on
    /// every call. Absent from reports made before it was measured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_bearer: Vec<Allowed>,
    /// The bearer call again, through a gateway that `fsync`s each audit record
    /// before the reply. Absent from reports made before it was measured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_bearer_fsync: Vec<Allowed>,
    /// The bearer call again, to a server set `isolation = "per-caller"`, so
    /// that each call goes to its caller's own upstream instance, opened by the
    /// warm-up. Absent from reports made before it was measured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_bearer_per_caller: Vec<Allowed>,
    /// The first call of each of a number of new callers to that per-caller
    /// server, which opens the caller's instance before it is served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_caller_first_call: Option<PerCallerFirstCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<Denied>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slow_neighbour: Vec<SlowNeighbour>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_rss: Option<IdleRss>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_instantiate: Option<WasmInstantiate>,
}

/// How long a fresh instance of a compiled WASM component takes to make, timed
/// in-process through the sandbox's own API.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WasmInstantiate {
    /// The component's file name, and its size.
    pub component: String,
    pub component_bytes: u64,
    /// Compiling it, once.
    pub compile_us: u64,
    /// The first instance made after compiling it.
    pub first_us: u64,
    /// Every instance after the warm-up: each with a store, a memory and a WASI
    /// context of its own.
    pub instantiate: Summary,
}

/// An allowlisted call, straight to the upstream and through the gateway, at one
/// client count. `added_*` is the gateway's cost; `ratio_*` is the same as a
/// multiple, which is what travels between machines.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Allowed {
    pub concurrency: usize,
    pub direct: Summary,
    pub gateway: Summary,
    pub added_p50_us: i64,
    pub added_p99_us: i64,
    pub ratio_p50: f64,
    pub ratio_p99: f64,
}

impl Allowed {
    pub fn new(concurrency: usize, direct: Summary, gateway: Summary) -> Self {
        Allowed {
            concurrency,
            added_p50_us: signed_diff(gateway.p50_us, direct.p50_us),
            added_p99_us: signed_diff(gateway.p99_us, direct.p99_us),
            ratio_p50: ratio(gateway.p50_us, direct.p50_us),
            ratio_p99: ratio(gateway.p99_us, direct.p99_us),
            direct,
            gateway,
        }
    }
}

/// The first call of each new caller to a per-caller server, one caller after
/// another: the instance it opens (for an HTTP server, a session: its
/// `initialize` and `tools/list`) and then the call itself. Set against
/// `allowed_bearer_per_caller`'s calls, which find their instance open.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PerCallerFirstCall {
    /// How many callers made a first call.
    pub callers: usize,
    pub first_call: Summary,
    /// Why the gateway's ledger does not show an instance opened for each
    /// caller, when it does not: the calls above may then have been measured
    /// on the shared path, and the run fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_isolated: Option<String>,
}

/// A call the allowlist refuses. No upstream is involved, so its cost is the
/// gateway's alone; `ratio_p50_vs_direct` sets it against a direct upstream call
/// at the same client count, to be comparable across machines.
///
/// `added_*` is how much longer it takes than that direct call: the floor of a
/// round trip on this machine, a request and an answer over loopback, which a
/// refusal costs too. Absent from reports made before it was recorded.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Denied {
    pub concurrency: usize,
    pub gateway: Summary,
    pub ratio_p50_vs_direct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_p50_us: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_p99_us: Option<i64>,
}

impl Denied {
    pub fn new(concurrency: usize, direct: &Summary, gateway: Summary) -> Self {
        Denied {
            concurrency,
            ratio_p50_vs_direct: ratio(gateway.p50_us, direct.p50_us),
            added_p50_us: Some(signed_diff(gateway.p50_us, direct.p50_us)),
            added_p99_us: Some(signed_diff(gateway.p99_us, direct.p99_us)),
            gateway,
        }
    }
}

/// Calls to fast upstreams with no slow call in flight (`alone`), and while one
/// upstream is busy answering a slow call (`beside_slow`). A gateway that keeps
/// its upstreams independent shows a ratio near 1.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlowNeighbour {
    /// Upstream transport: `http` or `stdio`.
    pub transport: String,
    pub upstreams: usize,
    pub slow_ms: u64,
    pub concurrency: usize,
    pub alone: Summary,
    pub beside_slow: Summary,
    pub slow_calls_completed: u64,
    pub ratio_p50: f64,
    pub ratio_p99: f64,
}

impl SlowNeighbour {
    pub fn ratios(mut self) -> Self {
        self.ratio_p50 = ratio(self.beside_slow.p50_us, self.alone.p50_us);
        self.ratio_p99 = ratio(self.beside_slow.p99_us, self.alone.p99_us);
        self
    }
}

/// Resident memory of the gateway process (not its stdio children), idle and
/// after a burst of calls.
///
/// The resident set splits into anonymous memory (heap and stacks: what the
/// gateway allocated) and file-backed pages (mostly its own executable). The
/// file-backed part moves between runs of one binary with the kernel's page
/// cache, so anonymous memory is the steadier measure of what the gateway costs.
/// It is Linux-only, and absent from reports made before it was recorded.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdleRss {
    pub upstreams: usize,
    /// Whether the admin listener was on, the console opened, before the
    /// memory was read. Absent from reports made before it was.
    #[serde(default)]
    pub console: bool,
    pub idle_rss_kb: u64,
    pub idle_hwm_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_anon_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_file_kb: Option<u64>,
    pub after_load_rss_kb: u64,
    pub after_load_hwm_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_load_anon_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_load_file_kb: Option<u64>,
    pub load_requests: usize,
}

pub fn ratio(a: u64, b: u64) -> f64 {
    if b == 0 {
        0.0
    } else {
        a as f64 / b as f64
    }
}

fn signed_diff(a: u64, b: u64) -> i64 {
    i64::try_from(a).unwrap_or(i64::MAX) - i64::try_from(b).unwrap_or(i64::MAX)
}

/// Add to `out` a scenario's calls if not every one of the `requests` it made
/// came back as expected.
fn count_calls(out: &mut Vec<String>, what: String, calls: &Summary, requests: usize) {
    if calls.errors > 0 || calls.n < requests {
        out.push(format!(
            "{what}: {} of {requests} calls came back as expected",
            calls.n
        ));
    }
}

impl Report {
    /// Where the run fell short of a measurement: a scenario in which a call
    /// failed or came back wrong, or one that made fewer calls than it was
    /// asked to. Its percentiles would then describe only the calls that went
    /// right, and a gateway that broke halfway could read as fast.
    pub fn shortfalls(&self) -> Vec<String> {
        let (sc, requests) = (&self.scenarios, self.params.requests);
        let mut out = Vec::new();
        for (name, rows) in [
            ("allowed", &sc.allowed),
            ("allowed-bearer", &sc.allowed_bearer),
            ("allowed-bearer-fsync", &sc.allowed_bearer_fsync),
            ("allowed-bearer-per-caller", &sc.allowed_bearer_per_caller),
        ] {
            for a in rows {
                let c = a.concurrency;
                let direct = format!("{name}, {c} client(s), straight to the upstream");
                count_calls(&mut out, direct, &a.direct, requests);
                let via = format!("{name}, {c} client(s), through the gateway");
                count_calls(&mut out, via, &a.gateway, requests);
            }
        }
        for d in &sc.denied {
            let what = format!("denied, {} client(s)", d.concurrency);
            count_calls(&mut out, what, &d.gateway, requests);
        }
        if let Some(w) = &sc.wasm_instantiate {
            count_calls(
                &mut out,
                "wasm-instantiate".into(),
                &w.instantiate,
                requests,
            );
        }
        if let Some(f) = &sc.per_caller_first_call {
            count_calls(
                &mut out,
                "per-caller first calls".into(),
                &f.first_call,
                f.callers,
            );
            out.extend(f.not_isolated.clone());
        }
        // These run for a time rather than a number of calls: none may fail.
        for n in &sc.slow_neighbour {
            let failed = n.alone.errors + n.beside_slow.errors;
            if failed > 0 {
                out.push(format!(
                    "slow-neighbour over {}: {failed} calls failed",
                    n.transport
                ));
            }
        }
        out
    }

    /// The report as Markdown: a header and one table per scenario that ran.
    pub fn render(&self) -> String {
        let mut s = String::new();
        let m = &self.machine;
        let _ = writeln!(s, "## mcpdef-bench — {}", self.mcpdef_version);
        let _ = writeln!(
            s,
            "\n{} {} · {} CPUs{}{} · {} run",
            m.os,
            m.arch,
            m.cpus,
            m.cpu_model
                .as_deref()
                .map(|c| format!(" ({c})"))
                .unwrap_or_default(),
            self.commit
                .as_deref()
                .map(|c| format!(" · commit `{}`", c.chars().take(12).collect::<String>()))
                .unwrap_or_default(),
            self.params.size().name(),
        );
        if let Some(note) = &self.note {
            let _ = writeln!(s, "\n> {note}");
        }
        let sc = &self.scenarios;

        if !sc.allowed.is_empty() {
            allowed_table(
                &mut s,
                "allowed — what the gateway adds to an allowlisted call",
                &sc.allowed,
            );
        }
        if !sc.allowed_bearer.is_empty() {
            allowed_table(
                &mut s,
                "allowed-bearer — the same, with an RS256 bearer token checked on every call",
                &sc.allowed_bearer,
            );
        }
        if !sc.allowed_bearer_fsync.is_empty() {
            allowed_table(
                &mut s,
                "allowed-bearer-fsync — the same, with each audit record fsynced before the reply",
                &sc.allowed_bearer_fsync,
            );
        }
        if !sc.allowed_bearer_per_caller.is_empty() {
            allowed_table(
                &mut s,
                "allowed-bearer-per-caller — the bearer call, to the caller's own instance of a per-caller server",
                &sc.allowed_bearer_per_caller,
            );
        }
        if let Some(f) = &sc.per_caller_first_call {
            let _ = writeln!(
                s,
                "\n### per-caller first call — a new caller's first call, which opens its instance\n\n\
                 | callers | p50 | p90 | max | errors |\n\
                 |---|---|---|---|---|\n\
                 | {} | {} | {} | {} | {} |",
                f.callers,
                fmt_us(f.first_call.p50_us),
                fmt_us(f.first_call.p90_us),
                fmt_us(f.first_call.max_us),
                f.first_call.errors,
            );
        }

        if !sc.denied.is_empty() {
            let _ = writeln!(
                s,
                "\n### denied — a call the allowlist refuses (no upstream involved)\n\n\
                 | clients | p50 | p99 | over a direct call, p50 | over a direct call, p99 | calls/s | p50 vs a direct call | errors |\n\
                 |---|---|---|---|---|---|---|---|"
            );
            let added = |us: Option<i64>| us.map(fmt_signed_us).unwrap_or_else(|| "—".into());
            for d in &sc.denied {
                let _ = writeln!(
                    s,
                    "| {} | {} | {} | {} | {} | {:.0} | {:.2}× | {} |",
                    d.concurrency,
                    fmt_us(d.gateway.p50_us),
                    fmt_us(d.gateway.p99_us),
                    added(d.added_p50_us),
                    added(d.added_p99_us),
                    d.gateway.rps,
                    d.ratio_p50_vs_direct,
                    d.gateway.errors,
                );
            }
        }

        if let Some(first) = sc.slow_neighbour.first() {
            let _ = writeln!(
                s,
                "\n### slow-neighbour — {} upstreams, one answering in {}; latency of calls to the other {}\n\n\
                 | upstreams over | clients | p99 alone | p99 beside the slow one | p99 ratio | p50 ratio | slow calls done | errors |\n\
                 |---|---|---|---|---|---|---|---|",
                first.upstreams,
                fmt_us(first.slow_ms * 1000),
                first.upstreams.saturating_sub(1),
            );
            for n in &sc.slow_neighbour {
                let _ = writeln!(
                    s,
                    "| {} | {} | {} | {} | **{:.1}×** | {:.1}× | {} | {} |",
                    n.transport,
                    n.concurrency,
                    fmt_us(n.alone.p99_us),
                    fmt_us(n.beside_slow.p99_us),
                    n.ratio_p99,
                    n.ratio_p50,
                    n.slow_calls_completed,
                    n.alone.errors + n.beside_slow.errors,
                );
            }
        }

        if let Some(r) = &sc.idle_rss {
            let _ = writeln!(
                s,
                "\n### idle-rss — the gateway process fronting {} stdio upstreams{}\n\n\
                 | | idle | after {} calls |\n|---|---|---|",
                r.upstreams,
                if r.console { ", the console on" } else { "" },
                r.load_requests,
            );
            let kb = |v: Option<u64>| v.map(fmt_kb).unwrap_or_else(|| "—".into());
            let _ = writeln!(
                s,
                "| anonymous (heap, stacks) | {} | {} |",
                kb(r.idle_anon_kb),
                kb(r.after_load_anon_kb),
            );
            let _ = writeln!(
                s,
                "| file-backed (mostly the executable) | {} | {} |",
                kb(r.idle_file_kb),
                kb(r.after_load_file_kb),
            );
            let _ = writeln!(
                s,
                "| RSS | {} | {} |",
                fmt_kb(r.idle_rss_kb),
                fmt_kb(r.after_load_rss_kb),
            );
            let _ = writeln!(
                s,
                "\nPeak RSS: {}. Compare anonymous memory: the file-backed part moves with the \
                 kernel's page cache between runs of the same binary.",
                kb(r.after_load_hwm_kb.or(r.idle_hwm_kb)),
            );
        }

        if let Some(w) = &sc.wasm_instantiate {
            let i = &w.instantiate;
            let _ = writeln!(
                s,
                "\n### wasm-instantiate — a fresh instance of a compiled component ({}, {:.0} KiB)\n\n\
                 | compiling it, once | the first instance | instances after: p50 | p90 | p99 | max | errors |\n\
                 |---|---|---|---|---|---|---|\n\
                 | {} | {} | {} | {} | {} | {} | {} |",
                w.component,
                w.component_bytes as f64 / 1024.0,
                fmt_us(w.compile_us),
                fmt_us(w.first_us),
                fmt_us(i.p50_us),
                fmt_us(i.p90_us),
                fmt_us(i.p99_us),
                fmt_us(i.max_us),
                i.errors,
            );
        }
        s
    }
}

/// One allowed scenario's table: each client count, direct and through the
/// gateway.
fn allowed_table(s: &mut String, title: &str, rows: &[Allowed]) {
    let _ = writeln!(
        s,
        "\n### {title}\n\n\
         | clients | direct p50 | direct p99 | via gateway p50 | via gateway p99 | added p50 | added p99 | gateway calls/s | errors |\n\
         |---|---|---|---|---|---|---|---|---|"
    );
    for a in rows {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} | {:.0} | {} |",
            a.concurrency,
            fmt_us(a.direct.p50_us),
            fmt_us(a.direct.p99_us),
            fmt_us(a.gateway.p50_us),
            fmt_us(a.gateway.p99_us),
            fmt_signed_us(a.added_p50_us),
            fmt_signed_us(a.added_p99_us),
            a.gateway.rps,
            a.direct.errors + a.gateway.errors,
        );
    }
}

pub fn fmt_us(us: u64) -> String {
    if us < 1_000 {
        format!("{us} µs")
    } else if us < 1_000_000 {
        format!("{:.2} ms", us as f64 / 1e3)
    } else {
        format!("{:.2} s", us as f64 / 1e6)
    }
}

fn fmt_signed_us(us: i64) -> String {
    let sign = if us < 0 { "−" } else { "+" };
    format!("{sign}{}", fmt_us(us.unsigned_abs()))
}

pub fn fmt_kb(kb: u64) -> String {
    format!("{:.1} MiB", kb as f64 / 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_in_their_natural_unit() {
        assert_eq!(fmt_us(250), "250 µs");
        assert_eq!(fmt_us(1_500), "1.50 ms");
        assert_eq!(fmt_us(5_000_000), "5.00 s");
        assert_eq!(fmt_signed_us(-1_500), "−1.50 ms");
        assert_eq!(fmt_kb(10_240), "10.0 MiB");
    }

    #[test]
    fn allowed_derives_the_gateways_cost() {
        let direct = Summary {
            p50_us: 100,
            p99_us: 200,
            ..Summary::default()
        };
        let gateway = Summary {
            p50_us: 150,
            p99_us: 500,
            ..Summary::default()
        };
        let a = Allowed::new(1, direct, gateway);
        assert_eq!((a.added_p50_us, a.added_p99_us), (50, 300));
        assert!((a.ratio_p50 - 1.5).abs() < 1e-9);
        assert!((a.ratio_p99 - 2.5).abs() < 1e-9);
    }

    #[test]
    fn denied_says_how_much_longer_a_refusal_takes_than_a_direct_call() {
        let direct = Summary {
            p50_us: 80,
            p99_us: 200,
            ..Summary::default()
        };
        let refused = Summary {
            p50_us: 90,
            p99_us: 250,
            ..Summary::default()
        };
        let d = Denied::new(1, &direct, refused);
        assert_eq!((d.added_p50_us, d.added_p99_us), (Some(10), Some(50)));
        let mut r: Report =
            serde_json::from_str(include_str!("../baselines/serialized.json")).unwrap();
        let old = r.render();
        r.scenarios = Scenarios {
            denied: vec![d],
            ..Scenarios::default()
        };
        let md = r.render();
        assert!(
            md.contains("| 1 | 90 µs | 250 µs | +10 µs | +50 µs |"),
            "{md}"
        );
        // A report made before the difference was recorded still renders.
        assert!(old.contains(" | — | — | "), "{old}");
    }

    #[test]
    fn allowed_bearer_has_its_own_table() {
        let mut r: Report =
            serde_json::from_str(include_str!("../baselines/serialized.json")).unwrap();
        let summary = |p50_us, p99_us| Summary {
            p50_us,
            p99_us,
            ..Summary::default()
        };
        r.scenarios = Scenarios {
            allowed_bearer: vec![Allowed::new(1, summary(80, 200), summary(280, 900))],
            ..Scenarios::default()
        };
        let md = r.render();
        assert!(md.contains("### allowed-bearer — "), "{md}");
        assert!(md.contains("| +200 µs | +700 µs |"), "{md}");
        assert!(!md.contains("### allowed — "), "{md}");
        assert!(!md.contains("### allowed-bearer-fsync — "), "{md}");

        r.scenarios = Scenarios {
            allowed_bearer_fsync: vec![Allowed::new(1, summary(80, 200), summary(1_080, 2_200))],
            ..Scenarios::default()
        };
        let md = r.render();
        assert!(md.contains("### allowed-bearer-fsync — "), "{md}");
        assert!(md.contains("| +1.00 ms | +2.00 ms |"), "{md}");
        assert!(!md.contains("### allowed-bearer — "), "{md}");
    }

    #[test]
    fn per_caller_has_its_tables_and_a_failed_first_call_is_a_shortfall() {
        let mut r: Report =
            serde_json::from_str(include_str!("../baselines/serialized.json")).unwrap();
        let summary = |n, p50_us, p99_us| Summary {
            n,
            p50_us,
            p90_us: p99_us,
            p99_us,
            max_us: p99_us,
            ..Summary::default()
        };
        let requests = r.params.requests;
        r.scenarios = Scenarios {
            allowed_bearer_per_caller: vec![Allowed::new(
                1,
                summary(requests, 80, 200),
                summary(requests, 300, 950),
            )],
            per_caller_first_call: Some(PerCallerFirstCall {
                callers: 32,
                first_call: summary(32, 1_500, 4_000),
                not_isolated: None,
            }),
            ..Scenarios::default()
        };
        let md = r.render();
        assert!(md.contains("### allowed-bearer-per-caller — "), "{md}");
        assert!(md.contains("| +220 µs | +750 µs |"), "{md}");
        assert!(
            md.contains("| 32 | 1.50 ms | 4.00 ms | 4.00 ms | 0 |"),
            "{md}"
        );
        assert!(r.shortfalls().is_empty(), "{:?}", r.shortfalls());

        r.scenarios.per_caller_first_call = Some(PerCallerFirstCall {
            callers: 32,
            first_call: Summary {
                errors: 1,
                ..summary(31, 1_500, 4_000)
            },
            not_isolated: Some("one instance served them all".into()),
        });
        let shortfalls = r.shortfalls();
        assert_eq!(
            shortfalls,
            [
                "per-caller first calls: 31 of 32 calls came back as expected",
                "one instance served them all"
            ]
        );
    }

    #[test]
    fn a_zero_denominator_is_not_a_panic() {
        assert_eq!(ratio(5, 0), 0.0);
    }

    #[test]
    fn the_slow_neighbour_table_says_how_many_clients_called() {
        let mut r: Report =
            serde_json::from_str(include_str!("../baselines/serialized.json")).unwrap();
        let summary = |p99_us| Summary {
            p50_us: 1_000,
            p99_us,
            ..Summary::default()
        };
        r.scenarios = Scenarios {
            slow_neighbour: vec![SlowNeighbour {
                transport: "http".into(),
                upstreams: 20,
                slow_ms: 5_000,
                concurrency: 200,
                alone: summary(40_000),
                beside_slow: summary(42_000),
                slow_calls_completed: 3,
                ratio_p50: 0.0,
                ratio_p99: 0.0,
            }
            .ratios()],
            ..Scenarios::default()
        };
        let md = r.render();
        assert!(
            md.contains("| upstreams over | clients | p99 alone |"),
            "{md}"
        );
        assert!(
            md.contains("| http | 200 | 40.00 ms | 42.00 ms | **1.1×** | 1.0× | 3 | 0 |"),
            "{md}"
        );
    }

    fn idle_rss(anon: Option<u64>) -> IdleRss {
        IdleRss {
            upstreams: 10,
            console: true,
            idle_rss_kb: 9_216,
            idle_hwm_kb: Some(9_216),
            idle_anon_kb: anon,
            idle_file_kb: anon.map(|a| 9_216 - a),
            after_load_rss_kb: 10_240,
            after_load_hwm_kb: Some(10_240),
            after_load_anon_kb: anon.map(|a| a * 2),
            after_load_file_kb: anon.map(|a| 10_240 - a * 2),
            load_requests: 1000,
        }
    }

    #[test]
    fn idle_rss_shows_the_anonymous_and_file_backed_parts() {
        let mut r: Report =
            serde_json::from_str(include_str!("../baselines/serialized.json")).unwrap();
        r.scenarios = Scenarios {
            idle_rss: Some(idle_rss(Some(1_024))),
            ..Scenarios::default()
        };
        let md = r.render();
        assert!(
            md.contains("| anonymous (heap, stacks) | 1.0 MiB | 2.0 MiB |"),
            "{md}"
        );
        assert!(
            md.contains("| file-backed (mostly the executable) | 8.0 MiB | 8.0 MiB |"),
            "{md}"
        );
        assert!(md.contains("| RSS | 9.0 MiB | 10.0 MiB |"), "{md}");
        assert!(md.contains("Peak RSS: 10.0 MiB."), "{md}");
        // Without the split, as off Linux or in an old report, the cells say so.
        r.scenarios.idle_rss = Some(idle_rss(None));
        assert!(r.render().contains("| anonymous (heap, stacks) | — | — |"));
    }

    #[test]
    fn a_commit_is_cut_to_twelve_characters_not_bytes() {
        let mut r: Report =
            serde_json::from_str(include_str!("../baselines/serialized.json")).unwrap();
        r.commit = Some("0123456789abcdef".into());
        assert!(r.render().contains(" · commit `0123456789ab`"));
        // `--commit` takes any string. Byte 12 of this one falls inside its
        // sixth `é`, where a cut by bytes panics.
        r.commit = Some(format!("a{}", "é".repeat(15)));
        let cut = format!(" · commit `a{}`", "é".repeat(11));
        assert!(r.render().contains(&cut));
    }

    /// A run with a failed call, or a call missing, is no measurement: its
    /// percentiles leave those calls out.
    #[test]
    fn a_run_whose_calls_did_not_all_come_back_falls_short() {
        let complete: Report =
            serde_json::from_str(include_str!("../baselines/serialized.json")).unwrap();
        assert_eq!(complete.shortfalls(), Vec::<String>::new());

        let mut failed = complete.clone();
        let row = &mut failed.scenarios.allowed[0].gateway;
        (row.n, row.errors) = (2_997, 3);
        assert_eq!(
            failed.shortfalls(),
            ["allowed, 1 client(s), through the gateway: 2997 of 3000 calls came back as expected"]
        );

        // A worker that stopped early takes its calls with it, and counts none
        // of them as errors.
        let mut missing = complete.clone();
        missing.scenarios.denied[0].gateway.n = 2_999;
        assert_eq!(
            missing.shortfalls(),
            ["denied, 1 client(s): 2999 of 3000 calls came back as expected"]
        );

        let mut slow = complete.clone();
        slow.scenarios.slow_neighbour[0].beside_slow.errors = 2;
        assert_eq!(
            slow.shortfalls(),
            ["slow-neighbour over http: 2 calls failed"]
        );
    }

    /// Every committed run made all its calls, and every one came back as
    /// expected.
    #[test]
    fn the_committed_runs_fall_short_nowhere() {
        for text in [
            include_str!("../baselines/serialized.json"),
            include_str!("../baselines/serialized-quick.json"),
            include_str!("../baselines/serialized-200-clients.json"),
            include_str!("../baselines/release-build-glibc.json"),
            include_str!("../baselines/release-build-static-musl.json"),
            include_str!("../baselines/0.4.0-glibc.json"),
            include_str!("../baselines/0.4.0-static-musl.json"),
            include_str!("../baselines/audit-fsync-and-wasm-glibc.json"),
            include_str!("../baselines/audit-fsync-static-musl.json"),
            include_str!("../baselines/wasm-instantiate-static-musl.json"),
            include_str!("../baselines/0.5.0-long-glibc-1.json"),
            include_str!("../baselines/0.5.0-long-glibc-2.json"),
            include_str!("../baselines/0.5.0-long-glibc-3.json"),
            include_str!("../baselines/0.5.0-long-static-musl-1.json"),
            include_str!("../baselines/0.5.0-long-static-musl-2.json"),
            include_str!("../baselines/0.5.0-long-static-musl-3.json"),
            include_str!("../baselines/0.6.0-glibc.json"),
            include_str!("../baselines/0.6.0-static-musl.json"),
            include_str!("../baselines/0.6.0-long-glibc-1.json"),
            include_str!("../baselines/0.6.0-long-glibc-2.json"),
            include_str!("../baselines/0.6.0-long-glibc-3.json"),
            include_str!("../baselines/0.6.0-long-static-musl-1.json"),
            include_str!("../baselines/0.6.0-long-static-musl-2.json"),
            include_str!("../baselines/0.6.0-long-static-musl-3.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-glibc.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-static-musl.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-long-glibc-1.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-long-glibc-2.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-long-glibc-3.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-long-static-musl-1.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-long-static-musl-2.json"),
            include_str!("../baselines/0.5.0-beside-0.6.0-long-static-musl-3.json"),
            include_str!("../baselines/0.7.0-long-glibc-1.json"),
            include_str!("../baselines/0.7.0-long-glibc-2.json"),
            include_str!("../baselines/0.7.0-long-glibc-3.json"),
            include_str!("../baselines/0.7.0-long-static-musl-1.json"),
            include_str!("../baselines/0.7.0-long-static-musl-2.json"),
            include_str!("../baselines/0.7.0-long-static-musl-3.json"),
            include_str!("../baselines/0.6.0-beside-0.7.0-long-glibc-1.json"),
            include_str!("../baselines/0.6.0-beside-0.7.0-long-glibc-2.json"),
            include_str!("../baselines/0.6.0-beside-0.7.0-long-glibc-3.json"),
            include_str!("../baselines/0.6.0-beside-0.7.0-long-static-musl-1.json"),
            include_str!("../baselines/0.6.0-beside-0.7.0-long-static-musl-2.json"),
            include_str!("../baselines/0.6.0-beside-0.7.0-long-static-musl-3.json"),
        ] {
            let run: Report = serde_json::from_str(text).unwrap();
            assert_eq!(run.shortfalls(), Vec::<String>::new(), "{:?}", run.note);
        }
    }

    #[test]
    fn absent_anonymous_memory_leaves_the_json_as_it_was() {
        let json = serde_json::to_value(idle_rss(None)).unwrap();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert!(!keys
            .iter()
            .any(|k| k.ends_with("_anon_kb") || k.ends_with("_file_kb")));
        let json = serde_json::to_value(idle_rss(Some(800))).unwrap();
        assert_eq!(json["idle_anon_kb"], 800);
        assert_eq!(json["after_load_file_kb"], 10_240 - 1_600);
    }
}
