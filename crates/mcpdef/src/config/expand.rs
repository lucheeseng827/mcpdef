//! `${VAR}` in a config's string values, from the environment (DIRECTION `D-09`).
//!
//! A CI job or a pod with no mounted file sets what differs per run in the
//! environment: an upstream URL, a listen address, a path. The config names it
//! as `${UPSTREAM_URL}` inside a string, and it is read once, as the config is.
//!
//! - **Only string values** are expanded, inside tables, arrays and inline
//!   tables at any depth. A key never is, and a number or a boolean cannot be
//!   written as `${…}`: it is a string, and the field that wants a number
//!   refuses it as it refuses any string.
//! - **A variable that is not set is an error**, naming it, never an empty
//!   string: a config that silently reads `""` for a URL or a path does the
//!   wrong thing quietly. Set it to the empty string explicitly when that is
//!   meant.
//! - **`$${` writes a literal `${`.** A `$` not followed by `{` is itself.
//! - A name is `[A-Za-z_][A-Za-z0-9_]*`. `${}` and a name with anything else in
//!   it are errors, as is a `${` that is never closed.
//! - **No injection.** The value is put back as a TOML string through
//!   `toml_edit`, which escapes it, so a variable holding quotes, newlines or
//!   `]` cannot change the config's structure. Line numbers in a later parse
//!   error still point at the line written.
//! - Secrets still belong in a secret field (`{ env = "NAME" }`, `{ file = … }`):
//!   those are read when used and never sit in the parsed config as text.
//!
//! A config held to a signed bundle (`--bundle-trust`) is never expanded, and
//! one that writes `${` at all is refused: what runs must be exactly what was
//! signed ([`refuse`]).

/// Whether `text` uses expansion at all. A config without `${` is parsed as it
/// always was, untouched.
pub(super) fn wanted(text: &str) -> bool {
    text.contains("${")
}

/// `text` with every `${VAR}` in its string values replaced by `lookup(VAR)`.
pub(super) fn expand(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    let mut at = Vec::new();
    table(doc.as_table_mut(), lookup, &mut at)?;
    Ok(doc.to_string())
}

/// The error for a config held to a signed bundle that uses `${…}`.
///
/// Only string values are looked at, the ones [`expand`] reads: a `${` in a
/// comment or a key means nothing to it, and a signed config is not refused
/// for one.
pub(super) fn refuse(text: &str) -> Result<(), String> {
    // Any `${` in a string, the `$${` escape included: an expanded parse
    // would read `$${` as `${` and a literal one as `$${`, so the same text
    // would mean two things. A held config writes neither.
    //
    // Text that is not TOML at all is the literal parse's to refuse, with
    // its own error.
    let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
        return Ok(());
    };
    let mut at = Vec::new();
    match held_table(doc.as_table(), &mut at) {
        false => Ok(()),
        true => Err(format!(
            "{}: a config held to a signed bundle may not use `${{…}}` (or `$${{`) in a value: \
             what runs must be exactly what was signed, so it is never read from the environment",
            at.join(".")
        )),
    }
}

/// Whether a string value in `t` writes `${`; `at` is left at the first.
fn held_table(t: &toml_edit::Table, at: &mut Vec<String>) -> bool {
    for (key, item) in t.iter() {
        at.push(key.to_string());
        let found = match item {
            toml_edit::Item::Value(v) => held_value(v, at),
            toml_edit::Item::Table(t) => held_table(t, at),
            toml_edit::Item::ArrayOfTables(a) => a.iter().enumerate().any(|(i, t)| {
                at.push(i.to_string());
                let found = held_table(t, at);
                if !found {
                    at.pop();
                }
                found
            }),
            toml_edit::Item::None => false,
        };
        if found {
            return true;
        }
        at.pop();
    }
    false
}

fn held_value(v: &toml_edit::Value, at: &mut Vec<String>) -> bool {
    match v {
        toml_edit::Value::String(s) => s.value().contains("${"),
        toml_edit::Value::Array(a) => a.iter().enumerate().any(|(i, v)| {
            at.push(i.to_string());
            let found = held_value(v, at);
            if !found {
                at.pop();
            }
            found
        }),
        toml_edit::Value::InlineTable(t) => t.iter().any(|(key, v)| {
            at.push(key.to_string());
            let found = held_value(v, at);
            if !found {
                at.pop();
            }
            found
        }),
        _ => false,
    }
}

fn table(
    t: &mut toml_edit::Table,
    lookup: &dyn Fn(&str) -> Option<String>,
    at: &mut Vec<String>,
) -> Result<(), String> {
    for (key, item) in t.iter_mut() {
        at.push(key.get().to_string());
        item_(item, lookup, at)?;
        at.pop();
    }
    Ok(())
}

fn item_(
    item: &mut toml_edit::Item,
    lookup: &dyn Fn(&str) -> Option<String>,
    at: &mut Vec<String>,
) -> Result<(), String> {
    match item {
        toml_edit::Item::Value(v) => value(v, lookup, at),
        toml_edit::Item::Table(t) => table(t, lookup, at),
        toml_edit::Item::ArrayOfTables(a) => {
            for (i, t) in a.iter_mut().enumerate() {
                at.push(i.to_string());
                table(t, lookup, at)?;
                at.pop();
            }
            Ok(())
        }
        toml_edit::Item::None => Ok(()),
    }
}

fn value(
    v: &mut toml_edit::Value,
    lookup: &dyn Fn(&str) -> Option<String>,
    at: &mut Vec<String>,
) -> Result<(), String> {
    match v {
        toml_edit::Value::String(s) => {
            let raw = s.value();
            if !raw.contains('$') {
                return Ok(());
            }
            let expanded = string(raw, lookup).map_err(|e| format!("{}: {e}", at.join(".")))?;
            if expanded == *raw {
                return Ok(());
            }
            // Written back as a one-line basic string, escaped: toml_edit's own
            // choice for a value with a newline is a `"""` string over several
            // lines, which would move every line after it and a later parse
            // error's line number with them.
            let decor = s.decor().clone();
            let mut new: toml_edit::Value = basic(&expanded)
                .parse()
                .map_err(|e| format!("{}: {e}", at.join(".")))?;
            *new.decor_mut() = decor;
            *v = new;
            Ok(())
        }
        toml_edit::Value::Array(a) => {
            for (i, v) in a.iter_mut().enumerate() {
                at.push(i.to_string());
                value(v, lookup, at)?;
                at.pop();
            }
            Ok(())
        }
        toml_edit::Value::InlineTable(t) => {
            for (key, v) in t.iter_mut() {
                at.push(key.get().to_string());
                value(v, lookup, at)?;
                at.pop();
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `s` as a TOML basic string on one line: `"`, `\` and every control
/// character escaped.
fn basic(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One string, expanded.
pub(super) fn string(raw: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        if let Some(lit) = after.strip_prefix("${") {
            // `$${` → `${`
            out.push_str("${");
            rest = lit;
        } else if let Some(body) = after.strip_prefix('{') {
            let Some(end) = body.find('}') else {
                return Err("`${` is not closed with `}`".into());
            };
            let name = &body[..end];
            if !is_name(name) {
                return Err(format!(
                    "`${{{name}}}` is not a variable name (letters, digits and `_`, not starting \
                     with a digit)"
                ));
            }
            match lookup(name) {
                Some(v) => out.push_str(&v),
                None => {
                    return Err(format!(
                        "reads `${{{name}}}`, and {name} is not set (for a literal `${{`, write \
                         `$${{`)"
                    ))
                }
            }
            rest = &body[end + 1..];
        } else {
            out.push('$');
            rest = after;
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn is_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "URL" => Some("https://up.example/mcp".into()),
            "PORT" => Some("7878".into()),
            "EMPTY" => Some(String::new()),
            "QUOTE" => Some("a\"b\nc ] = 1".into()),
            _ => None,
        }
    }

    #[test]
    fn a_string_is_expanded_in_place() {
        assert_eq!(string("${URL}", &env).unwrap(), "https://up.example/mcp");
        assert_eq!(string("0.0.0.0:${PORT}", &env).unwrap(), "0.0.0.0:7878");
        assert_eq!(string("a${EMPTY}b", &env).unwrap(), "ab");
        assert_eq!(
            string("cost $5, $${KEEP}", &env).unwrap(),
            "cost $5, ${KEEP}"
        );
        assert_eq!(string("no dollars", &env).unwrap(), "no dollars");
    }

    #[test]
    fn what_cannot_be_expanded_is_an_error_naming_it() {
        assert!(string("${UNSET}", &env)
            .unwrap_err()
            .contains("UNSET is not set"));
        assert!(string("${URL", &env).unwrap_err().contains("not closed"));
        assert!(string("${}", &env)
            .unwrap_err()
            .contains("not a variable name"));
        assert!(string("${1A}", &env)
            .unwrap_err()
            .contains("not a variable name"));
        assert!(string("${A-B}", &env)
            .unwrap_err()
            .contains("not a variable name"));
    }

    #[test]
    fn every_string_value_is_expanded_and_no_key_is() {
        let text = "[gateway]\nlisten = \"0.0.0.0:${PORT}\" # kept\n\n\
                    [[server]]\nid = \"${PORT}\"\ncommand = [\"x\", \"--url=${URL}\"]\n\
                    env = { \"${PORT}\" = \"${URL}\" }\n";
        let out = expand(text, &env).unwrap();
        assert!(out.contains("listen = \"0.0.0.0:7878\" # kept"), "{out}");
        assert!(out.contains("id = \"7878\""), "{out}");
        assert!(out.contains("\"--url=https://up.example/mcp\""), "{out}");
        assert!(
            out.contains("\"${PORT}\" = \"https://up.example/mcp\""),
            "{out}"
        );
    }

    #[test]
    fn a_value_cannot_change_the_structure() {
        let out = expand("a = \"${QUOTE}\"\nb = 2\n", &env).unwrap();
        let parsed: toml::Value = toml::from_str(&out).unwrap();
        assert_eq!(parsed["a"].as_str(), Some("a\"b\nc ] = 1"));
        assert_eq!(parsed["b"].as_integer(), Some(2));
        assert_eq!(parsed.as_table().unwrap().len(), 2);
    }

    #[test]
    fn the_error_says_where() {
        let e = expand("[[server]]\nid = \"x\"\ncommand = [\"${UNSET}\"]\n", &env).unwrap_err();
        assert!(e.starts_with("server.0.command.0:"), "{e}");
    }

    #[test]
    fn line_numbers_are_kept() {
        let text = "# one\n[gateway]\nlisten = \"${PORT}\"\nnot_a_key = 1\n";
        let out = expand(text, &env).unwrap();
        assert_eq!(
            out.lines().position(|l| l.starts_with("not_a_key")),
            text.lines().position(|l| l.starts_with("not_a_key"))
        );
    }

    #[test]
    fn line_numbers_are_kept_when_a_value_holds_a_newline() {
        // A value with a newline must stay one line, as an escaped basic
        // string: toml_edit's default form for it is a `"""` string over two.
        let text = "# one\n[gateway]\nlisten = \"${QUOTE}\"\nnot_a_key = 1\n";
        let out = expand(text, &env).unwrap();
        assert_eq!(
            out.lines().position(|l| l.starts_with("not_a_key")),
            text.lines().position(|l| l.starts_with("not_a_key")),
            "{out}"
        );
        let parsed: toml::Value = toml::from_str(&out).unwrap();
        assert_eq!(parsed["gateway"]["listen"].as_str(), Some("a\"b\nc ] = 1"));
    }

    #[test]
    fn a_bundle_config_may_not_read_the_environment() {
        assert!(refuse("a = \"plain $5\"").is_ok());
        let e = refuse("a = 1\n[[server]]\ncommand = [\"x\", \"${URL}\"]").unwrap_err();
        assert!(e.starts_with("server.0.command.1:"), "{e}");
        assert!(refuse("a = \"$${literal}\"").is_err());
        // Only a value is read for `${`: a comment or a key is not.
        assert!(refuse("# write ${URL} here\na = 1 # or ${PORT}\n\"${K}\" = 2").is_ok());
    }
}
