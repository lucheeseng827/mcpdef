// SPDX-License-Identifier: Apache-2.0
//! Ledgers written by earlier releases keep verifying, byte for byte.
//!
//! - `fixtures/ledger-0.2.1.jsonl` was written through the HTTP listener of an
//!   `mcpdef 0.2.1` build, whose audit code is the 0.2.1 release's. It holds every
//!   record shape that gateway writes: an allowed and a denied call, an unknown
//!   tool, and a forwarded method with no tool. It also holds caller-chosen tool
//!   names carrying a quote, a backslash, non-ASCII, CR/LF and a raw U+001F (seq 6).
//! - `fixtures/readme-example.jsonl` is the README's example: two calls, after
//!   the record that says the ledger's format.
//! - `fixtures/ledger-0.6.0.jsonl` was written by the `mcpdef-oss-v0.6.0` build:
//!   fourteen records appended through its audit code, between them every
//!   member and kind of record its gateway writes, then a bundle applied with
//!   `mcpdef bundle apply` and two calls judged by `mcpdef hook`. Like every
//!   ledger before this release's, it says no format: it is format 1.

use mcpdef_audit::{
    find, ledger_format, page, read_all, verify, Attrs, Entry, ExportFormat, Filter, Follow,
    Ledger, Record, LEDGER_KIND,
};
use mcpdef_core::Decision;
use std::path::{Path, PathBuf};

const HEAD_0_2_1: &str = "3123105e204e1fe4d458de731b426d850ab354936a93afee6d3795eea7c23582";
const HEAD_0_6_0: &str = "01a502480f6e9643bfab1cf29580992df4ce161e2abcb447c5ef3a796983ce75";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A scratch copy of a fixture, for tests that append to it or edit it.
fn copy_of(name: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::copy(fixture(name), &path).unwrap();
    (dir, path)
}

#[test]
fn a_0_2_1_ledger_still_verifies() {
    let report = verify(fixture("ledger-0.2.1.jsonl")).unwrap();
    assert!(report.ok(), "broken at {:?}", report.broken_at);
    assert_eq!(report.records, 8);
    assert_eq!(report.head, HEAD_0_2_1);
}

#[test]
fn its_records_serialize_back_byte_for_byte() {
    let text = std::fs::read_to_string(fixture("ledger-0.2.1.jsonl")).unwrap();
    for line in text.lines() {
        let rec: Record = serde_json::from_str(line).unwrap();
        assert_eq!(rec.export(ExportFormat::Json).unwrap(), line);
    }
}

/// `fixtures/ledger-0.2.1.{ocsf,cef,syslog}` are what the 0.2.1 build's
/// `mcpdef audit tail` printed for the fixture, with its product version
/// replaced by `{version}`. A SIEM parser written against them keeps working.
/// `fixtures/ledger-0.2.1.otlp` is the first OTLP export of it, from 0.5.0: a
/// span's ids are a function of its record, and stay so.
#[test]
fn its_records_export_exactly_as_0_2_1_did() {
    let records = read_all(fixture("ledger-0.2.1.jsonl")).unwrap();
    let formats = [
        (ExportFormat::Ocsf, "ocsf"),
        (ExportFormat::Cef, "cef"),
        (ExportFormat::Syslog, "syslog"),
        (ExportFormat::Otlp, "otlp"),
    ];
    for (format, name) in formats {
        let golden = std::fs::read_to_string(fixture(&format!("ledger-0.2.1.{name}")))
            .unwrap()
            .replace("{version}", env!("CARGO_PKG_VERSION"));
        let rendered: String = records
            .iter()
            .map(|r| r.export(format).unwrap() + "\n")
            .collect();
        assert_eq!(rendered, golden, "{name} export changed");
    }
}

#[test]
fn the_readme_example_verifies() {
    let report = verify(fixture("readme-example.jsonl")).unwrap();
    assert!(report.ok());
    assert_eq!(report.records, 3);
}

#[test]
fn a_gateway_resumes_the_chain_of_a_0_2_1_ledger() {
    let (_dir, path) = copy_of("ledger-0.2.1.jsonl");
    let mut led = Ledger::open(&path).unwrap();
    assert_eq!(led.head(), HEAD_0_2_1);
    assert_eq!(led.next_seq(), 8);
    let rec = led
        .append(Entry {
            agent: "agent:test".into(),
            server: "s0".into(),
            method: Some("tools/call".into()),
            tool: Some("echo".into()),
            decision: Decision::Allow,
            latency_ms: 1,
            attrs: Attrs::default(),
        })
        .unwrap();
    assert_eq!(rec.prev_hash, HEAD_0_2_1);
    let report = verify(&path).unwrap();
    assert!(report.ok());
    assert_eq!(report.records, 9);
}

/// Record 6 denied the crafted tool name `x<U+001F>allow`. The v1 hash joins the
/// fields with U+001F, so the same bytes also read as an *allowed* call to `x`
/// with the rule `deny<U+001F>unknown-tool`. That edit keeps the chain intact,
/// which is why `verify` reports the record instead of vouching for its fields.
#[test]
fn an_old_record_with_the_separator_is_reported() {
    let report = verify(fixture("ledger-0.2.1.jsonl")).unwrap();
    assert_eq!(report.ambiguous, vec![6]);

    let (_dir, path) = copy_of("ledger-0.2.1.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mut rec: Record = serde_json::from_str(&lines[6]).unwrap();
    assert_eq!(rec.decision, "deny");
    rec.tool = Some("x".into());
    rec.decision = "allow".into();
    rec.rule = Some("deny\u{1f}unknown-tool".into());
    lines[6] = serde_json::to_string(&rec).unwrap();
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();

    let report = verify(&path).unwrap();
    assert!(report.ok(), "the v1 encoding cannot see this edit");
    assert_eq!(report.ambiguous, vec![6], "but the record stays flagged");
}

#[test]
fn a_new_record_never_holds_the_separator() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let mut led = Ledger::open(&path).unwrap();
    let rec = led
        .append(Entry {
            agent: "agent:a\u{1f}b".into(),
            server: "s\u{1f}0".into(),
            method: Some("tools/call\u{1f}".into()),
            tool: Some("x\u{1f}allow".into()),
            decision: Decision::Deny {
                rule: "r\u{1f}1".into(),
                reason: "x".into(),
            },
            latency_ms: 0,
            attrs: Attrs::default(),
        })
        .unwrap();
    assert_eq!(rec.tool.as_deref(), Some("x\u{241f}allow"));
    assert_eq!(rec.agent, "agent:a\u{241f}b");
    assert_eq!(rec.server, "s\u{241f}0");
    assert_eq!(rec.method.as_deref(), Some("tools/call\u{241f}"));
    assert_eq!(rec.rule.as_deref(), Some("r\u{241f}1"));

    let report = verify(&path).unwrap();
    assert!(report.ok());
    assert!(report.ambiguous.is_empty());
}

#[test]
fn a_0_6_0_ledger_verifies_and_is_format_1() {
    let path = fixture("ledger-0.6.0.jsonl");
    let report = verify(&path).unwrap();
    assert!(report.ok(), "broken at {:?}", report.broken_at);
    assert_eq!((report.records, report.head.as_str()), (17, HEAD_0_6_0));
    assert!(report.ambiguous.is_empty());
    assert_eq!(ledger_format(&path).unwrap(), 1);

    // Each record reads with every member it holds known, and writes back
    // byte for byte; each exports.
    let text = std::fs::read_to_string(&path).unwrap();
    let kinds: Vec<Option<String>> = text
        .lines()
        .map(|line| {
            let rec: Record = serde_json::from_str(line).unwrap();
            assert!(rec.extra.is_empty(), "{line}");
            assert_eq!(rec.export(ExportFormat::Json).unwrap(), line);
            for format in [ExportFormat::Ocsf, ExportFormat::Cef, ExportFormat::Syslog] {
                assert!(rec.export(format).is_some(), "{format:?}: {line}");
            }
            rec.kind
        })
        .collect();
    for kind in ["admin", "reload", "upstream"] {
        assert!(kinds.contains(&Some(kind.to_string())), "{kind}");
    }
}

/// What reads a ledger reads 0.6.0's: newest first, by its number, and as it
/// comes.
#[test]
fn each_reader_reads_a_0_6_0_ledger() {
    let path = fixture("ledger-0.6.0.jsonl");
    let all = Filter::default();
    let newest = page(&path, None, 3, &all, u64::MAX).unwrap();
    let seqs: Vec<u64> = newest.records.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, [16, 15, 14]);
    assert_eq!(
        find(&path, 0).unwrap().unwrap().tool.as_deref(),
        Some("list_issues")
    );
    let hooked: Vec<u64> = Follow::start(&path)
        .unwrap()
        .read(100)
        .unwrap()
        .into_iter()
        .filter(|(r, _)| r.hook.is_some())
        .map(|(r, _)| r.seq)
        .collect();
    assert_eq!(hooked, [5, 15, 16]);
}

/// A gateway goes on with a 0.6.0 ledger's chain, and does not put a record
/// that says a format in the middle of it: a ledger says its format first, or
/// not at all.
#[test]
fn a_gateway_resumes_the_chain_of_a_0_6_0_ledger_and_says_no_format_in_it() {
    let (_dir, path) = copy_of("ledger-0.6.0.jsonl");
    let mut led = Ledger::open(&path).unwrap();
    assert_eq!((led.head(), led.next_seq()), (HEAD_0_6_0, 17));
    let rec = led
        .append(Entry {
            agent: "agent:test".into(),
            server: "github".into(),
            method: Some("tools/call".into()),
            tool: Some("list_issues".into()),
            decision: Decision::Allow,
            latency_ms: 1,
            attrs: Attrs::default(),
        })
        .unwrap();
    assert_eq!((rec.seq, rec.prev_hash.as_str()), (17, HEAD_0_6_0));
    let records = read_all(&path).unwrap();
    assert!(records
        .iter()
        .all(|r| r.kind.as_deref() != Some(LEDGER_KIND)));
    assert_eq!(ledger_format(&path).unwrap(), 1);
    let report = verify(&path).unwrap();
    assert!(report.ok(), "broken at {:?}", report.broken_at);
    assert_eq!(report.records, 18);
}
