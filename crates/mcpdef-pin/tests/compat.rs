// SPDX-License-Identifier: Apache-2.0
//! A pin store 0.6.0 kept is this release's. `fixtures/pins-0.6.0.toml` was
//! written by the `mcpdef-oss-v0.6.0` build's pin code: two pins that hold the
//! definition they were taken from, and one carried over from before 0.5.0,
//! its hash alone. It says no format: it is format 1.

use mcpdef_pin::{Judgement, PinStore};
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn a_0_6_0_store_loads_and_is_written_again_as_it_was_after_its_format() {
    let store = PinStore::load(fixture("pins-0.6.0.toml")).unwrap();
    assert_eq!(store.len(), 3);
    let list_issues = json!({
        "name": "list_issues",
        "description": "List the issues of a repository.",
        "inputSchema": {
            "type": "object",
            "properties": { "repo": { "type": "string" }, "state": { "type": "string" } },
            "required": ["repo"]
        }
    });
    assert_eq!(store.judge("github", &list_issues), Judgement::Match);
    let mut narrowed = list_issues.clone();
    narrowed["inputSchema"]["required"] = json!(["repo", "state"]);
    assert!(
        matches!(store.judge("github", &narrowed), Judgement::Drift(Some(_))),
        "graded against the definition it holds"
    );
    assert!(store.pinned_definition("web", "fetch").is_some());
    assert_eq!(
        store.pinned_hash("github", "get_me"),
        Some("e8a7aee754aa40204d65dccc1f5b1e4b3bd54ee935f78e564c583946c094eae7")
    );
    assert_eq!(store.pinned_definition("github", "get_me"), None);

    // Written again: its format first, then the pins as 0.6.0 wrote them.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pins.toml");
    store.save(&path).unwrap();
    let written = std::fs::read_to_string(&path).unwrap();
    let kept = std::fs::read_to_string(fixture("pins-0.6.0.toml")).unwrap();
    assert_eq!(written.strip_prefix("format = 1\n\n"), Some(kept.as_str()));
    assert_eq!(PinStore::load(&path).unwrap().len(), 3);
}
