// SPDX-License-Identifier: Apache-2.0
//! What a 0.6.0 node keeps, this release takes as it is: its signed bundle,
//! and the floor it keeps in `state_dir`. `fixtures/0.6.0/` holds what the
//! `mcpdef-oss-v0.6.0` build's own commands wrote: `policy.bundle`, signed
//! with `mcpdef bundle sign` at revision 2; `bundle.jwks`, the public half of
//! the key that signed it, as `mcpdef bundle jwks` printed it; and
//! `bundle.json`, the floor `mcpdef bundle apply` left. (Its `revoked.json`,
//! what `mcpdef tls revoke` left, is read in `tls::issued`'s tests.) Neither
//! file 0.6.0 wrote says a format: each is format 1.

use mcpdef::bundle::{self, Floor, FLOOR_FILE};
use mcpdef_audit::receipt::Keys;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mcpdef");

/// The key that signed the 0.6.0 bundle.
const KID: &str = "mcpdef:bundle:DNgXa2Dayh93";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/0.6.0")
        .join(name)
}

fn mcpdef(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn a_0_6_0_bundle_verifies_under_the_keys_it_was_published_with() {
    let text = std::fs::read_to_string(fixture("policy.bundle")).unwrap();
    let jwks = std::fs::read_to_string(fixture("bundle.jwks")).unwrap();
    let opened = bundle::open(&text, &Keys::from_jwks(&jwks).unwrap()).unwrap();
    assert_eq!((opened.revision, opened.kid.as_str()), (2, KID));
    assert_eq!(opened.issued_at, "2026-11-28T09:20:36.289Z");
    assert!(
        opened.config.contains("id = \"github\""),
        "{}",
        opened.config
    );

    let dir = tempfile::tempdir().unwrap();
    let verified = mcpdef(
        dir.path(),
        &[
            "bundle",
            "verify",
            "--trust",
            fixture("bundle.jwks").to_str().unwrap(),
            fixture("policy.bundle").to_str().unwrap(),
        ],
    );
    assert!(verified.status.success(), "{}", said(&verified));
    assert!(
        said(&verified).starts_with(&format!("bundle OK · revision 2 · signed by {KID}")),
        "{}",
        said(&verified)
    );
}

/// The floor a 0.6.0 node kept holds it at its revision: the same bundle
/// again changes nothing, an older one is refused, and a newer one raises
/// the floor, which then says its format.
#[test]
fn a_0_6_0_nodes_floor_holds_it_and_is_raised_in_this_releases_format() {
    let dir = tempfile::tempdir().unwrap();
    let node = dir.path();
    let text = std::fs::read_to_string(fixture("policy.bundle")).unwrap();
    let jwks = std::fs::read_to_string(fixture("bundle.jwks")).unwrap();
    let opened = bundle::open(&text, &Keys::from_jwks(&jwks).unwrap()).unwrap();
    // The node as 0.6.0's `bundle apply` left it: the bundle's config in
    // place, the bundle beside it, and its floor in `state_dir`.
    std::fs::write(node.join("mcpdef.toml"), &opened.config).unwrap();
    std::fs::write(node.join("mcpdef.toml.bundle"), &text).unwrap();
    std::fs::copy(fixture("policy.bundle"), node.join("r2.bundle")).unwrap();
    std::fs::create_dir_all(node.join("state")).unwrap();
    let kept = std::fs::read_to_string(fixture("bundle.json")).unwrap();
    std::fs::write(node.join("state").join(FLOOR_FILE), &kept).unwrap();
    assert_eq!(
        Floor::read(&node.join("state")).unwrap(),
        Some(Floor {
            revision: 2,
            config: opened.config_digest(),
            kid: KID.into(),
            applied_at: "2026-11-28T09:20:36.300Z".into(),
        })
    );

    // Trusted: the key that signed it, and one to sign the next revision.
    let made = mcpdef(node, &["bundle", "key", "--out", "next.jwk"]);
    assert!(made.status.success(), "{}", said(&made));
    let next = mcpdef(node, &["bundle", "jwks", "--key", "next.jwk"]);
    assert!(next.status.success(), "{}", said(&next));
    let mut keys: serde_json::Value = serde_json::from_str(&jwks).unwrap();
    let next: serde_json::Value = serde_json::from_slice(&next.stdout).unwrap();
    keys["keys"]
        .as_array_mut()
        .unwrap()
        .push(next["keys"][0].clone());
    std::fs::write(node.join("keys.json"), keys.to_string()).unwrap();
    let apply = |name: &str| mcpdef(node, &["bundle", "apply", name, "--trust", "keys.json"]);

    let again = apply("r2.bundle");
    assert!(again.status.success(), "{}", said(&again));
    assert!(
        said(&again).contains("revision 2 is the one this node applied last"),
        "{}",
        said(&again)
    );
    let floor = node.join("state").join(FLOOR_FILE);
    assert_eq!(
        std::fs::read_to_string(&floor).unwrap(),
        kept,
        "left as it was"
    );

    let signed = mcpdef(
        node,
        &[
            "bundle",
            "sign",
            "--config",
            "mcpdef.toml",
            "--key",
            "next.jwk",
            "--revision",
            "3",
            "--out",
            "r3.bundle",
        ],
    );
    assert!(signed.status.success(), "{}", said(&signed));
    let raised = apply("r3.bundle");
    assert!(raised.status.success(), "{}", said(&raised));
    let written = std::fs::read_to_string(&floor).unwrap();
    assert!(
        written.starts_with("{\n  \"format\": 1,\n  \"revision\": 3,\n"),
        "{written}"
    );
    let older = apply("r2.bundle");
    assert!(!older.status.success(), "{}", said(&older));
    assert!(
        said(&older).contains("revision 2 is older than revision 3"),
        "{}",
        said(&older)
    );
}
