//! The `url` argument operator: a value that is a URL, judged by its scheme,
//! host and port as parsed, not as text (DIRECTION `D-07`).
//!
//! A `glob` compares text. On a URL that is a trap: `https://example.com/*`
//! is right only because of the `/` after the host, and any other spelling of
//! the same host (`HTTPS://Example.COM`, `example.com.`, a punycode name, a
//! port) either slips past an allow or past a deny. This operator parses the
//! value as a browser does (the WHATWG URL rules, through the `url` crate) and
//! matches what was parsed:
//!
//! - **Hosts**: `example.com` is that name exactly; `*.example.com` is exactly
//!   one more label (`a.example.com`, not `example.com` or `a.b.example.com`);
//!   `.example.com` is the name and every name under it. Names are compared as the URL rules write them: lower case,
//!   internationalised names in punycode, one trailing dot dropped. An IP
//!   address matches only when it is listed, never by a name pattern.
//! - **Schemes**: `http` and `https` unless the operator lists others, so a
//!   `file:`, `data:` or `javascript:` value never matches by default.
//! - **Ports**: any, unless listed; a URL with no port has its scheme's
//!   default (443, 80).
//!
//! A value that does not parse, has no host, or is not a string never matches.
//! In the allow-then-deny shape that is the safe answer: it falls through to
//! the deny.
//!
//! **Neither does a value that parsers read differently.** The tool behind the
//! gateway is rarely a browser: Python's `urllib` or curl reads
//! `https://example.com\@evil.test/` as a request to `evil.test`, where the URL
//! rules read `example.com`. A value with a backslash, a control character or
//! whitespace inside it is one of those, and is never matched, so an allow is
//! never granted on a reading the tool may not share.
//!
//! Host names are normalised (lower case, punycode) for the schemes the URL
//! rules know (`http`, `https`, `ws`, `wss`, `ftp`). A host under any other
//! scheme listed in `schemes` is compared as it is written.

use std::net::IpAddr;

/// A host pattern, normalised when the operator is built.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostPattern {
    /// This name exactly.
    Exact(String),
    /// Exactly one label more than this suffix (`*.example.com`).
    OneLabel(String),
    /// This name and every name under it (`.example.com`).
    Domain(String),
    /// This address exactly.
    Ip(IpAddr),
}

/// The `url` operator: what a URL argument must be to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlMatch {
    hosts: Vec<HostPattern>,
    schemes: Vec<String>,
    ports: Option<Vec<u16>>,
}

impl UrlMatch {
    /// Build the operator, or say what is wrong with it: no hosts, a pattern
    /// that is not a host, a scheme that is not one, or no ports in a list.
    pub fn new(
        hosts: &[String],
        schemes: Option<&[String]>,
        ports: Option<&[u16]>,
    ) -> Result<Self, String> {
        if hosts.is_empty() {
            return Err("`hosts` is empty: list at least one host".into());
        }
        let hosts = hosts
            .iter()
            .map(|h| pattern(h).map_err(|e| format!("host '{h}' {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        let schemes = match schemes {
            None => vec!["http".to_string(), "https".to_string()],
            Some([]) => return Err("`schemes` is empty: omit it for http and https".into()),
            Some(list) => list
                .iter()
                .map(|s| {
                    let lower = s.to_ascii_lowercase();
                    let mut chars = lower.chars();
                    let ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                        && chars.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
                    ok.then_some(lower)
                        .ok_or_else(|| format!("scheme '{s}' is not a URL scheme"))
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        let ports = match ports {
            Some([]) => return Err("`ports` is empty: omit it for any port".into()),
            Some(list) if list.contains(&0) => return Err("port 0 is not a port".into()),
            other => other.map(<[u16]>::to_vec),
        };
        Ok(UrlMatch {
            hosts,
            schemes,
            ports,
        })
    }

    /// Whether `value` is a URL this operator admits.
    pub fn matches(&self, value: &str) -> bool {
        let value = value.trim();
        // What parsers read differently is never matched: a backslash, which
        // the URL rules take as `/` and others as part of a user name, and a
        // control character or whitespace, which the URL rules drop and
        // others keep (see the module's doc).
        if value
            .chars()
            .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
        {
            return false;
        }
        let Ok(url) = ::url::Url::parse(value) else {
            return false;
        };
        if !self.schemes.iter().any(|s| s == url.scheme()) {
            return false;
        }
        if let Some(ports) = &self.ports {
            match url.port_or_known_default() {
                Some(port) if ports.contains(&port) => {}
                _ => return false,
            }
        }
        match url.host() {
            Some(::url::Host::Domain(name)) => {
                let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
                self.hosts.iter().any(|p| host_matches(p, &name))
            }
            Some(::url::Host::Ipv4(ip)) => self.hosts.contains(&HostPattern::Ip(IpAddr::V4(ip))),
            Some(::url::Host::Ipv6(ip)) => self.hosts.contains(&HostPattern::Ip(IpAddr::V6(ip))),
            None => false,
        }
    }
}

fn host_matches(pattern: &HostPattern, name: &str) -> bool {
    match pattern {
        HostPattern::Exact(p) => name == p,
        HostPattern::OneLabel(suffix) => name
            .strip_suffix(suffix.as_str())
            .and_then(|head| head.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        HostPattern::Domain(domain) => {
            name == domain
                || name
                    .strip_suffix(domain.as_str())
                    .is_some_and(|head| head.ends_with('.') && head.len() > 1)
        }
        HostPattern::Ip(_) => false,
    }
}

/// A host pattern as written, normalised as a URL's host would be.
fn pattern(raw: &str) -> Result<HostPattern, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("is empty".into());
    }
    if raw.contains(['/', '@', '?', '#', ' ']) || raw.contains("://") {
        return Err("is not a host: write the name alone, with no scheme, path or user".into());
    }
    // An IPv6 address in one pair of brackets, or bare; an IPv4 address bare.
    let unbracketed = match raw.strip_prefix('[') {
        Some(rest) => rest
            .strip_suffix(']')
            .ok_or("has a `[` with no `]`: write an IPv6 address as `[2001:db8::1]`")?,
        None if raw.ends_with(']') => {
            return Err("has a `]` with no `[`: write an IPv6 address as `[2001:db8::1]`".into())
        }
        None => raw,
    };
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(HostPattern::Ip(ip));
    }
    if raw.starts_with('[') {
        return Err("is not an IPv6 address inside its brackets".into());
    }
    if raw.contains(':') {
        return Err("has a port: list ports in `ports`".into());
    }
    let (kind, name): (fn(String) -> HostPattern, &str) = if let Some(rest) = raw.strip_prefix("*.")
    {
        (HostPattern::OneLabel, rest)
    } else if let Some(rest) = raw.strip_prefix('.') {
        (HostPattern::Domain, rest)
    } else {
        (HostPattern::Exact, raw)
    };
    if name.contains('*') {
        return Err("has a `*` other than a leading `*.`".into());
    }
    match ::url::Host::parse(name) {
        Ok(::url::Host::Domain(d)) => {
            let d = d.strip_suffix('.').unwrap_or(&d).to_ascii_lowercase();
            if d.is_empty() {
                return Err("names no host".into());
            }
            Ok(kind(d))
        }
        // `127.1` or `0x7f000001` with no pattern on it is an address the
        // URL rules read in a form `IpAddr` does not: ask for the usual one.
        Ok(_) if raw == name => {
            Err("is an address in a form other than dotted: write it as `a.b.c.d`".into())
        }
        Ok(_) => Err("is an address with a pattern on it: list the address alone".into()),
        Err(e) => Err(format!("is not a host name ({e})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(hosts: &[&str]) -> UrlMatch {
        let hosts: Vec<String> = hosts.iter().map(|s| s.to_string()).collect();
        UrlMatch::new(&hosts, None, None).unwrap()
    }

    #[test]
    fn an_exact_host_is_that_host_however_it_is_spelt() {
        let ok = m(&["example.com"]);
        for url in [
            "https://example.com/",
            "https://example.com",
            "HTTPS://EXAMPLE.COM/path?q=1",
            "https://example.com./x",
            "http://example.com:8080/",
            "https://user:pw@example.com/",
        ] {
            assert!(ok.matches(url), "{url}");
        }
    }

    #[test]
    fn what_a_glob_would_let_through_does_not_match() {
        let ok = m(&["example.com"]);
        for url in [
            "https://example.com.evil.test/",
            "https://example.com@evil.test/",
            "https://evil.test/example.com",
            "https://evil.test/?u=https://example.com/",
            "https://notexample.com/",
            "https://a.example.com/",
            "file:///etc/passwd",
            "javascript:alert(1)//example.com",
            "data:text/html,example.com",
            "example.com",
            "",
            "not a url",
        ] {
            assert!(!ok.matches(url), "{url}");
        }
    }

    #[test]
    fn what_parsers_read_differently_never_matches() {
        // Each is `example.com` to the URL rules, and something else, or an
        // error, to an RFC 3986 parser or curl.
        let ok = m(&["example.com"]);
        for url in [
            "https://example.com\\@evil.test/",
            "https:\\\\example.com/",
            "https://exa\tmple.com/",
            "https://example.com\n/",
            "https://exam ple.com/",
            "https://example.com/\u{7f}",
        ] {
            assert!(!ok.matches(url), "{url:?}");
        }
        // Space at either end is not inside it.
        assert!(ok.matches("  https://example.com/  "));
    }

    #[test]
    fn one_label_and_domain_patterns() {
        let one = m(&["*.example.com"]);
        assert!(one.matches("https://docs.example.com/"));
        assert!(!one.matches("https://example.com/"));
        assert!(!one.matches("https://a.b.example.com/"));
        assert!(!one.matches("https://evilexample.com/"));

        let all = m(&[".example.com"]);
        assert!(all.matches("https://example.com/"));
        assert!(all.matches("https://a.b.example.com/"));
        assert!(!all.matches("https://evilexample.com/"));
        assert!(!all.matches("https://example.com.evil.test/"));
    }

    #[test]
    fn international_names_compare_in_punycode() {
        let ok = m(&["bücher.example"]);
        assert!(ok.matches("https://xn--bcher-kva.example/"));
        assert!(ok.matches("https://BÜCHER.example/"));
    }

    #[test]
    fn an_address_matches_only_when_listed() {
        let ok = m(&["203.0.113.7", "[2001:db8::1]", "example.com"]);
        assert!(ok.matches("http://203.0.113.7/"));
        assert!(ok.matches("http://[2001:db8::1]:8080/"));
        assert!(!ok.matches("http://203.0.113.8/"));
        // The URL rules read `0xCB007107` and `3405803783` as 203.0.113.7 too.
        assert!(ok.matches("http://3405803783/"));
        assert!(!m(&["example.com"]).matches("http://127.0.0.1/"));
    }

    #[test]
    fn schemes_and_ports() {
        let hosts = vec!["example.com".to_string()];
        let https = UrlMatch::new(&hosts, Some(&["HTTPS".to_string()]), Some(&[443])).unwrap();
        assert!(https.matches("https://example.com/"));
        assert!(https.matches("https://example.com:443/"));
        assert!(!https.matches("http://example.com/"));
        assert!(!https.matches("https://example.com:8443/"));

        let ws = UrlMatch::new(&hosts, Some(&["wss".to_string()]), None).unwrap();
        assert!(ws.matches("wss://example.com/socket"));
        assert!(!ws.matches("https://example.com/"));
    }

    #[test]
    fn a_bad_operator_is_refused_with_its_reason() {
        let none: Vec<String> = Vec::new();
        assert!(UrlMatch::new(&none, None, None)
            .unwrap_err()
            .contains("empty"));
        for (bad, why) in [
            ("https://example.com", "not a host"),
            ("example.com/path", "not a host"),
            ("example.com:443", "port"),
            ("a.*.example.com", "`*`"),
            ("*", "`*`"),
            ("*.203.0.113.7", "address"),
            ("127.1", "dotted"),
            ("[[::1]]", "IPv6"),
            ("[::1", "`]`"),
            ("::1]", "`[`"),
            ("[example.com]", "IPv6"),
            ("", "empty"),
        ] {
            let e = UrlMatch::new(&[bad.to_string()], None, None).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
        let hosts = vec!["example.com".to_string()];
        assert!(UrlMatch::new(&hosts, Some(&[]), None).is_err());
        assert!(UrlMatch::new(&hosts, Some(&["ht tp".to_string()]), None).is_err());
        assert!(UrlMatch::new(&hosts, None, Some(&[])).is_err());
        assert!(UrlMatch::new(&hosts, None, Some(&[0])).is_err());
        // An IPv6 address bare, or in one pair of brackets, is the same entry.
        let bare = UrlMatch::new(&["::1".to_string()], None, None).unwrap();
        assert!(bare.matches("http://[::1]/"));
    }

    proptest::proptest! {
        /// No value makes `matches` panic.
        #[test]
        fn any_value_is_answered(value in ".*") {
            let _ = m(&["example.com", "*.example.com", ".docs.example.com"]).matches(&value);
        }

        /// A listed name with anything appended as a further label never
        /// matches: `example.com.evil.test` is not `example.com`.
        #[test]
        fn a_suffix_on_an_allowed_host_never_matches(label in "[a-z0-9-]{1,20}") {
            let ok = m(&["example.com", "*.example.com", ".example.com"]);
            let url = format!("https://example.com.{label}/");
            proptest::prop_assert!(!ok.matches(&url), "{}", url);
        }
    }
}
