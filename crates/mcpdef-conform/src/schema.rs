// SPDX-License-Identifier: Apache-2.0
//! A tool's schemas, checked as JSON Schema: each keyword JSON Schema defines
//! holds the kind of value it gives that keyword, through every schema nested
//! in it, and an `enum` names at least one value.
//!
//! What is checked is that, and no more. A `pattern` is checked to be a
//! string, and not compiled: its dialect is ECMA-262's, which no regex engine
//! in the tree speaks. A `$ref` is not followed. What a schema asks of an
//! argument is not tested: that would take an argument, and a call. A keyword
//! JSON Schema does not define is let be, as JSON Schema lets it be.

use serde_json::Value;

/// How deep a schema is followed. What is nested past this is not checked,
/// and saying so is a problem of its own.
pub(crate) const DEEPEST: usize = 32;

/// The types JSON Schema names.
const TYPES: &[&str] = &[
    "null", "boolean", "object", "array", "number", "string", "integer",
];

/// What is wrong with `schema`, a tool's `field` (`inputSchema` or
/// `outputSchema`): it is to be a JSON Schema object whose `type` is
/// `object`. Each problem starts with where it is.
pub(crate) fn tool_schema(field: &str, schema: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if !schema.is_object() {
        problems.push(format!("{field}: {}, not a JSON object", kind(schema)));
        return problems;
    }
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        problems.push(format!("{field}: its `type` is not \"object\""));
    }
    walk(field, schema, 0, &mut problems);
    problems
}

/// Check `schema`, at `path`, `depth` schemas deep.
fn walk(path: &str, schema: &Value, depth: usize, out: &mut Vec<String>) {
    let map = match schema {
        Value::Bool(_) => return,
        Value::Object(map) => map,
        other => {
            out.push(format!(
                "{path}: {}, where a schema is an object or a boolean",
                kind(other)
            ));
            return;
        }
    };
    if depth >= DEEPEST {
        out.push(format!(
            "{path}: nested more than {DEEPEST} schemas deep, and not checked past that"
        ));
        return;
    }
    let deeper = depth + 1;
    for (key, value) in map {
        let at = format!("{path}.{key}");
        match key.as_str() {
            "type" => types(&at, value, out),
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
                match value.as_object() {
                    Some(members) => {
                        for (name, member) in members {
                            walk(&format!("{at}.{name}"), member, deeper, out);
                        }
                    }
                    None => out.push(format!("{at}: {}, not an object of schemas", kind(value))),
                }
            }
            // Before 2020-12 it could also be an array, a schema for each
            // item in turn.
            "items" => match value.as_array() {
                Some(schemas) => {
                    for (i, item) in schemas.iter().enumerate() {
                        walk(&format!("{at}[{i}]"), item, deeper, out);
                    }
                }
                None => walk(&at, value, deeper, out),
            },
            "additionalProperties"
            | "additionalItems"
            | "unevaluatedProperties"
            | "unevaluatedItems"
            | "contains"
            | "propertyNames"
            | "not"
            | "if"
            | "then"
            | "else" => walk(&at, value, deeper, out),
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => match value.as_array() {
                Some(schemas) if !schemas.is_empty() => {
                    for (i, member) in schemas.iter().enumerate() {
                        walk(&format!("{at}[{i}]"), member, deeper, out);
                    }
                }
                _ => out.push(format!("{at}: not a non-empty array of schemas")),
            },
            "required" => names(&at, value, out),
            "dependentRequired" => match value.as_object() {
                Some(members) => {
                    for (name, member) in members {
                        names(&format!("{at}.{name}"), member, out);
                    }
                }
                None => out.push(format!("{at}: {}, not an object", kind(value))),
            },
            // Draft 7's: each a schema, or an array of names.
            "dependencies" => match value.as_object() {
                Some(members) => {
                    for (name, member) in members {
                        let at = format!("{at}.{name}");
                        if member.is_array() {
                            names(&at, member, out);
                        } else {
                            walk(&at, member, deeper, out);
                        }
                    }
                }
                None => out.push(format!("{at}: {}, not an object", kind(value))),
            },
            // Each of these holds a value of one kind; a keyword whose value is
            // of that kind passes to the last arm.
            "enum" | "examples" if !value.is_array() => {
                out.push(format!("{at}: {}, not an array", kind(value)));
            }
            // An array, but empty: no value can be one of none.
            "enum" if value.as_array().is_some_and(Vec::is_empty) => {
                out.push(format!("{at}: an empty array, so no value is allowed"));
            }
            "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
            | "maxProperties" | "minContains" | "maxContains"
                if !non_negative_integer(value) =>
            {
                out.push(format!("{at}: {}, not a non-negative integer", kind(value)));
            }
            "minimum" | "maximum" if !value.is_number() => {
                out.push(format!("{at}: {}, not a number", kind(value)));
            }
            // A boolean in draft 4, a number since.
            "exclusiveMinimum" | "exclusiveMaximum"
                if !value.is_number() && !value.is_boolean() =>
            {
                out.push(format!("{at}: {}, not a number", kind(value)));
            }
            "multipleOf" if !value.as_f64().is_some_and(|n| n > 0.0) => {
                out.push(format!("{at}: not a number above 0"));
            }
            "uniqueItems" | "readOnly" | "writeOnly" | "deprecated" if !value.is_boolean() => {
                out.push(format!("{at}: {}, not a boolean", kind(value)));
            }
            "$schema" | "$id" | "$ref" | "$anchor" | "$dynamicRef" | "$dynamicAnchor"
            | "$comment" | "title" | "description" | "pattern" | "format" | "contentEncoding"
            | "contentMediaType"
                if !value.is_string() =>
            {
                out.push(format!("{at}: {}, not a string", kind(value)));
            }
            // `const` and `default` take any value, and a keyword JSON
            // Schema does not define is let be.
            _ => {}
        }
    }
}

/// `type`: one of [`TYPES`], or a non-empty array of them, none twice.
fn types(at: &str, value: &Value, out: &mut Vec<String>) {
    let named = |name: &str| TYPES.contains(&name);
    match value {
        Value::String(name) if named(name) => {}
        Value::String(name) => out.push(format!("{at}: \"{name}\" is not a JSON Schema type")),
        Value::Array(names) if !names.is_empty() => {
            let mut seen = Vec::new();
            for name in names {
                match name.as_str() {
                    Some(name) if !named(name) => {
                        out.push(format!("{at}: \"{name}\" is not a JSON Schema type"));
                    }
                    Some(name) if seen.contains(&name) => {
                        out.push(format!("{at}: \"{name}\" is named twice"));
                    }
                    Some(name) => seen.push(name),
                    None => out.push(format!("{at}: {}, not a type's name", kind(name))),
                }
            }
        }
        other => out.push(format!(
            "{at}: {}, not a type's name or an array of them",
            kind(other)
        )),
    }
}

/// An array of property names, none twice.
fn names(at: &str, value: &Value, out: &mut Vec<String>) {
    let Some(list) = value.as_array() else {
        out.push(format!("{at}: {}, not an array of names", kind(value)));
        return;
    };
    let mut seen = Vec::new();
    for name in list {
        match name.as_str() {
            Some(name) if seen.contains(&name) => {
                out.push(format!("{at}: \"{name}\" is named twice"));
            }
            Some(name) => seen.push(name),
            None => out.push(format!("{at}: {}, not a name", kind(name))),
        }
    }
}

/// 0, 1, 2…, written as an integer or as `2.0`.
fn non_negative_integer(value: &Value) -> bool {
    value.as_u64().is_some() || value.as_f64().is_some_and(|n| n >= 0.0 && n.fract() == 0.0)
}

/// What a value is, in words.
fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn problems(schema: Value) -> Vec<String> {
        tool_schema("inputSchema", &schema)
    }

    #[test]
    fn a_schema_as_tools_write_them_is_well_formed() {
        for schema in [
            json!({ "type": "object" }),
            json!({ "type": "object", "properties": {} }),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": { "type": "string", "minLength": 1, "pattern": "^/" },
                    "depth": { "type": ["integer", "null"], "minimum": 0, "maximum": 10 },
                    "mode": { "enum": ["r", "w"], "default": "r" },
                    "tags": { "type": "array", "items": { "type": "string" }, "uniqueItems": true },
                    "pair": { "type": "array", "items": [{ "type": "string" }, true] },
                    "either": { "anyOf": [{ "type": "string" }, { "$ref": "#/$defs/n" }] },
                    "free": true
                },
                "required": ["path"],
                "additionalProperties": false,
                "$defs": { "n": { "type": "number", "exclusiveMinimum": 0, "multipleOf": 0.5 } },
                "x-vendor": { "anything": ["at all"] }
            }),
            // Draft 4's boolean exclusive bounds, and a count written as 2.0.
            json!({ "type": "object", "properties": {
                "n": { "type": "number", "minimum": 0, "exclusiveMinimum": true },
                "s": { "type": "string", "maxLength": 2.0 }
            }}),
        ] {
            assert_eq!(problems(schema.clone()), Vec::<String>::new(), "{schema}");
        }
    }

    #[test]
    fn a_tool_schema_is_an_object_whose_type_is_object() {
        assert_eq!(
            problems(json!("object")),
            ["inputSchema: a string, not a JSON object"]
        );
        assert_eq!(
            problems(json!(true)),
            ["inputSchema: a boolean, not a JSON object"]
        );
        assert_eq!(
            problems(json!({ "properties": {} })),
            ["inputSchema: its `type` is not \"object\""]
        );
        assert_eq!(
            problems(json!({ "type": "array" })),
            ["inputSchema: its `type` is not \"object\""]
        );
    }

    #[test]
    fn each_misused_keyword_is_named_where_it_is() {
        let found = problems(json!({
            "type": "object",
            "properties": {
                "a": { "type": "strin" },
                "b": { "type": ["string", "string"] },
                "c": { "minLength": -1 },
                "d": { "items": "string" },
                "e": { "anyOf": [] },
                "f": { "enum": "x" },
                "f2": { "enum": [] },
                "g": { "uniqueItems": "yes" },
                "h": { "pattern": 3 },
                "i": { "multipleOf": 0 },
                "j": 7
            },
            "required": ["a", "a", 1]
        }));
        for expected in [
            "inputSchema.properties.a.type: \"strin\" is not a JSON Schema type",
            "inputSchema.properties.b.type: \"string\" is named twice",
            "inputSchema.properties.c.minLength: a number, not a non-negative integer",
            "inputSchema.properties.d.items: a string, where a schema is an object or a boolean",
            "inputSchema.properties.e.anyOf: not a non-empty array of schemas",
            "inputSchema.properties.f.enum: a string, not an array",
            "inputSchema.properties.f2.enum: an empty array, so no value is allowed",
            "inputSchema.properties.g.uniqueItems: a string, not a boolean",
            "inputSchema.properties.h.pattern: a number, not a string",
            "inputSchema.properties.i.multipleOf: not a number above 0",
            "inputSchema.properties.j: a number, where a schema is an object or a boolean",
            "inputSchema.required: \"a\" is named twice",
            "inputSchema.required: a number, not a name",
        ] {
            assert!(
                found.iter().any(|p| p == expected),
                "{expected} in {found:#?}"
            );
        }
        assert_eq!(found.len(), 13, "{found:#?}");
    }

    /// A schema nested past [`DEEPEST`] is said to be, once, and not
    /// followed further. (A reply nested past 128 levels does not parse.)
    #[test]
    fn a_schema_nested_past_the_limit_is_cut_off_once() {
        let mut schema = json!({ "type": "string" });
        for _ in 0..100 {
            schema = json!({ "not": schema });
        }
        let found = problems(json!({ "type": "object", "properties": { "deep": schema } }));
        assert_eq!(found.len(), 1, "{found:#?}");
        assert!(
            found[0].contains("nested more than 32 schemas deep"),
            "{found:#?}"
        );
    }
}
