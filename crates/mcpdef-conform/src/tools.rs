// SPDX-License-Identifier: Apache-2.0
//! Each tool a server lists, as it lists it: its digest, its name, its
//! description, its schemas, and what its annotations claim.

use crate::schema;
use serde::Serialize;
use serde_json::Value;

/// The first revision to say which characters a tool's name may hold: 1 to
/// 128 of ASCII letters, digits, `_`, `-` and `.`.
pub const NAMES_SINCE: &str = "2025-11-25";

/// How many problems a tool's entry keeps. Past this it says how many more
/// there were.
const KEPT: usize = 20;

/// A tool, as the server listed it.
#[derive(Debug, Clone, Serialize)]
pub struct Tool {
    /// Its name, or `None` when it gave none that is a string.
    pub name: Option<String>,
    /// The digest `mcpdef pin` records of it, for a later run to compare.
    pub digest: String,
    /// Whether it has a description that says something.
    pub described: bool,
    /// Whether its name is one [`NAMES_SINCE`] allows.
    pub name_allowed: bool,
    /// What its annotations claim of it, as the server claims it.
    pub claims: Claims,
    /// What is wrong with its definition, each starting with where.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

/// What a tool's annotations claim. Recorded as the server claims them:
/// conform calls no tool to find out whether a claim holds.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Claims {
    #[serde(rename = "readOnlyHint", skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(rename = "destructiveHint", skip_serializing_if = "Option::is_none")]
    pub destructive: Option<bool>,
    #[serde(rename = "idempotentHint", skip_serializing_if = "Option::is_none")]
    pub idempotent: Option<bool>,
    #[serde(rename = "openWorldHint", skip_serializing_if = "Option::is_none")]
    pub open_world: Option<bool>,
}

/// `tool`, as a server listed it.
pub(crate) fn examine(tool: &Value) -> Tool {
    let mut problems = Vec::new();
    if !tool.is_object() {
        problems.push("not a JSON object".to_string());
    }
    let name = tool.get("name").and_then(Value::as_str).map(str::to_string);
    if name.is_none() {
        problems.push("name: missing, or not a string".to_string());
    }
    let described = tool
        .get("description")
        .and_then(Value::as_str)
        .is_some_and(|text| !text.trim().is_empty());
    match tool.get("inputSchema") {
        Some(input) => problems.extend(schema::tool_schema("inputSchema", input)),
        None => problems.push("inputSchema: missing".to_string()),
    }
    if let Some(output) = tool.get("outputSchema") {
        problems.extend(schema::tool_schema("outputSchema", output));
    }
    let claims = claims(tool.get("annotations"), &mut problems);
    if problems.len() > KEPT {
        let more = problems.len() - KEPT;
        problems.truncate(KEPT);
        problems.push(format!("and {more} more"));
    }
    Tool {
        name_allowed: name.as_deref().is_some_and(name_allowed),
        name,
        digest: mcpdef_pin::tool_hash(tool),
        described,
        claims,
        problems,
    }
}

/// Whether `name` is one [`NAMES_SINCE`] allows.
pub(crate) fn name_allowed(name: &str) -> bool {
    (1..=128).contains(&name.chars().count())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// What `annotations` claims, and what in it is no claim it could make.
fn claims(annotations: Option<&Value>, problems: &mut Vec<String>) -> Claims {
    let Some(annotations) = annotations else {
        return Claims::default();
    };
    if !annotations.is_object() {
        problems.push("annotations: not a JSON object".to_string());
        return Claims::default();
    }
    let mut hint = |key: &str| match annotations.get(key) {
        None => None,
        Some(Value::Bool(claim)) => Some(*claim),
        Some(_) => {
            problems.push(format!("annotations.{key}: not a boolean"));
            None
        }
    };
    Claims {
        read_only: hint("readOnlyHint"),
        destructive: hint("destructiveHint"),
        idempotent: hint("idempotentHint"),
        open_world: hint("openWorldHint"),
    }
}

/// The names more than one of `tools` has, each once, in the order first met.
pub(crate) fn shared_names(tools: &[Tool]) -> Vec<String> {
    let mut shared: Vec<String> = Vec::new();
    for (i, tool) in tools.iter().enumerate() {
        let Some(name) = &tool.name else { continue };
        let again = tools[i + 1..]
            .iter()
            .any(|later| later.name.as_ref() == Some(name));
        if again && !shared.contains(name) {
            shared.push(name.clone());
        }
    }
    shared
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_tool_written_as_the_spec_has_it_has_no_problem() {
        let tool = json!({
            "name": "files.read_text-v2",
            "title": "Read a file",
            "description": "Read a text file.",
            "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } } },
            "outputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        });
        let seen = examine(&tool);
        assert_eq!(seen.name.as_deref(), Some("files.read_text-v2"));
        assert!(seen.described && seen.name_allowed);
        assert_eq!(seen.problems, Vec::<String>::new());
        assert_eq!(seen.digest, mcpdef_pin::tool_hash(&tool));
        assert_eq!(
            seen.claims,
            Claims {
                read_only: Some(true),
                open_world: Some(false),
                ..Claims::default()
            }
        );
    }

    #[test]
    fn what_a_definition_lacks_or_gets_wrong_is_said() {
        let seen = examine(&json!({
            "name": "has space",
            "description": "  ",
            "outputSchema": { "type": "string" },
            "annotations": { "destructiveHint": "yes" }
        }));
        assert!(!seen.described && !seen.name_allowed);
        assert_eq!(
            seen.problems,
            [
                "inputSchema: missing",
                "outputSchema: its `type` is not \"object\"",
                "annotations.destructiveHint: not a boolean",
            ]
        );
        let nameless = examine(&json!({ "inputSchema": { "type": "object" } }));
        assert_eq!(nameless.name, None);
        assert_eq!(nameless.problems, ["name: missing, or not a string"]);
        assert_eq!(examine(&json!("echo")).problems[0], "not a JSON object");
    }

    #[test]
    fn a_name_is_1_to_128_of_the_characters_2025_11_25_allows() {
        for name in ["a", "get_user", "files.read", "v-2", &"x".repeat(128)] {
            assert!(name_allowed(name), "{name}");
        }
        for name in ["", "has space", "a,b", "a/b", "naïve", &"x".repeat(129)] {
            assert!(!name_allowed(name), "{name}");
        }
    }

    #[test]
    fn a_definition_with_many_problems_keeps_twenty_and_counts_the_rest() {
        let properties: serde_json::Map<String, Value> =
            (0..30).map(|i| (format!("p{i}"), json!(i))).collect();
        let seen = examine(&json!({
            "name": "many",
            "inputSchema": { "type": "object", "properties": properties }
        }));
        assert_eq!(seen.problems.len(), 21);
        assert_eq!(seen.problems[20], "and 10 more");
    }

    #[test]
    fn names_two_tools_share_are_each_named_once() {
        let tools: Vec<Tool> = ["a", "b", "a", "c", "b", "a"]
            .iter()
            .map(|name| examine(&json!({ "name": name, "inputSchema": { "type": "object" } })))
            .collect();
        assert_eq!(shared_names(&tools), ["a", "b"]);
    }
}
