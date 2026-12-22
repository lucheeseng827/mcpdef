// SPDX-License-Identifier: Apache-2.0
//! From a config to a running gateway: the gateway it describes, the transport
//! each `[[server]]` entry names, and how the gateway keeps each one running.

use crate::config::{Config, ServerConfig, UpstreamAuth};
use crate::gateway::{Connect, Gateway, Startup, Supervised, UpstreamOptions};
use crate::listener::Fetching;
use anyhow::{Context, Result};
use mcpdef_audit::{Durability, Ledger};
use mcpdef_pin::PinStore;
use mcpdef_sandbox::{WasmComponentUpstream, WasmUpstream};
use mcpdef_secrets::SecretString;
use mcpdef_transport::{
    read_secret, Binding, EgressPolicy, HttpClient, RequestAuth, StaticAuth, StdioChild,
    TlsProfile, TlsSettings, TokenAuth, Transport,
};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Build the governed gateway from a (validated) config: open the audit ledger,
/// apply pinning / rate-limit / per-call timeout / RBAC, connect every upstream,
/// and persist any trust-on-first-use pins. Shared by `run`/`up` (then served)
/// and `call` (then issues one request). Does not enforce OAuth — that is the
/// HTTP listener's per-request job; the local CLI caller is trusted.
pub async fn build_gateway(cfg: &Config) -> Result<Gateway> {
    warn(cfg);
    if let Some(parent) = Path::new(&cfg.gateway.audit).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    let durability = match cfg.gateway.audit_fsync {
        true => Durability::Fsync,
        false => Durability::Os,
    };
    let ledger = Ledger::open_with(&cfg.gateway.audit, durability)
        .with_context(|| format!("opening audit ledger {}", cfg.gateway.audit))?;
    let mut gw = assemble(cfg, ledger, None)?;
    // Every upstream opens at once. One that does not start is logged, audited
    // and retried in the background while the gateway serves the rest; under
    // `[gateway] strict`, it fails the start.
    let startup = match cfg.gateway.strict {
        true => Startup::FailFast,
        false => Startup::Degraded,
    };
    gw.start_supervised(servers(cfg), startup).await?;
    // What the upstreams offer is known only now: a name two of them offer,
    // listed once from the first, or with prefixes a name too long for some
    // clients. Each is a warning, and under `strict` the start fails.
    let findings = tool_findings(cfg, &gw);
    if cfg.gateway.strict && !findings.is_empty() {
        let refused: Vec<String> = findings.iter().map(|f| format!("strict: {f}")).collect();
        anyhow::bail!("{}", refused.join("\n"));
    }
    for finding in &findings {
        eprintln!("mcpdef: warning — {finding}");
    }
    // Persist any trust-on-first-use pin additions made during connect.
    gw.persist_pins().context("saving pin store")?;
    Ok(gw)
}

/// The gateway `mcpdef filter` judges with: the one [`build_gateway`] builds,
/// writing to the same ledger, with no upstream opened, since the proxy in
/// front reaches them. Nor is a pin store read: filter mode never sees a
/// tool's definition, so no record of it may name a pinned one as the
/// definition its call was judged against.
pub fn build_filter(cfg: &Config) -> Result<Gateway> {
    // It lists no tools: what `tools/list` would show is beside the point.
    say(cfg.unlisted_warnings());
    if let Some(parent) = Path::new(&cfg.gateway.audit).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    let durability = match cfg.gateway.audit_fsync {
        true => Durability::Fsync,
        false => Durability::Os,
    };
    let ledger = Ledger::open_with(&cfg.gateway.audit, durability)
        .with_context(|| format!("opening audit ledger {}", cfg.gateway.audit))?;
    let mut unpinned = cfg.clone();
    unpinned.gateway.pins = None;
    assemble(&unpinned, ledger, None)
}

/// The gateway `mcpdef doctor` looks at: the one [`build_gateway`] builds,
/// with every upstream opened as it opens them, keeping nothing a running
/// gateway keeps. What it would keep goes in `scratch`, a directory the
/// caller throws away.
///
/// - Its ledger is there, so an upstream that will not open goes in no audit
///   trail.
/// - The pin store is read from where the config says, and saved, if at all,
///   only there: a tool seen for the first time is not pinned by a diagnosis.
/// - An upstream that does not open is reported, not fatal, `strict` or not.
/// - An opening may take `upstream_timeout_ms`, or `wait` where that is unset,
///   so that one wedged upstream cannot keep the report from finishing.
pub async fn examine(cfg: &Config, scratch: &Path, wait: Duration) -> Result<Gateway> {
    let audit = scratch.join("audit.log");
    let ledger = Ledger::open(&audit)
        .with_context(|| format!("opening a scratch ledger {}", audit.display()))?;
    let wait = cfg.gateway.upstream_timeout_set().unwrap_or(wait);
    let gw =
        assemble(cfg, ledger, Some(&scratch.join("pins.toml")))?.with_upstream_timeout(Some(wait));
    gw.start_supervised(servers(cfg), Startup::Degraded).await?;
    Ok(gw)
}

/// The gateway a config describes before any upstream opens: its policy and
/// pins, and all that judges a call, writing to `ledger`. The pins are saved
/// to `pins_to`, or where they were read from.
fn assemble(cfg: &Config, ledger: Ledger, pins_to: Option<&Path>) -> Result<Gateway> {
    let mut gw = Gateway::new(cfg.to_policy(), ledger, "agent:unknown");
    if let Some(pins_path) = &cfg.gateway.pins {
        let store =
            PinStore::load(pins_path).with_context(|| format!("loading pin store {pins_path}"))?;
        let saved = pins_to.map_or_else(|| Path::new(pins_path).to_path_buf(), Path::to_path_buf);
        gw = gw
            .with_pins(store, saved)
            .with_pin_accept(cfg.gateway.pin_accept.severity());
    }
    let (rl_per_tool, rl_global) = cfg.gateway.rate_limit_settings();
    Ok(gw
        .with_rate_limit(rl_per_tool, rl_global)
        .with_upstream_timeout(cfg.gateway.upstream_timeout())
        // RBAC over the allowlist for authenticated callers (a no-op when no
        // `[[role]]` is defined). The HTTP listener supplies the principal.
        .with_rbac(Some(cfg.rbac()))
        // The client keys it issued, which a listener that takes them reads.
        .with_keys(cfg.issued_keys())
        .with_max_subscriptions(cfg.gateway.max_subscriptions())
        // What a 2025-11-25 server may ask the client for, said to it as it
        // opens, and how long the client may take to answer.
        .with_input(
            cfg.gateway.input_capabilities(),
            cfg.gateway.input_timeout(),
        )
        // Policy-as-code rules (per-agent / per-argument) over the allowlist; a
        // no-op when no `[[policy]]` rules are defined.
        .with_policy_rules(cfg.policy_rules())
        // Inline injection / secret-exfil scanning (a no-op when mode is off).
        .with_inspect(cfg.gateway.inspect_scanner())
        // Which MCP revisions to answer for. Only `server/discover` reads this
        // on the gateway itself; the listener does its own per-request era
        // check, because that one needs the HTTP headers.
        .with_wire(cfg.gateway.wire)
        // How `tools/list` names each tool: as served, or with each server's
        // prefix.
        .with_tool_prefixes(cfg.tool_prefixes()))
}

/// Each `[[server]]`, in config order, as the gateway supervises it.
fn servers(cfg: &Config) -> Vec<Supervised> {
    cfg.servers.iter().map(|s| supervised(cfg, s)).collect()
}

/// Print what a config does that it should not have to (see
/// [`Config::warnings`]).
pub fn warn(cfg: &Config) {
    say(cfg.warnings());
}

fn say(warnings: Vec<String>) {
    for warning in warnings {
        eprintln!("mcpdef: warning — {warning}");
    }
}

/// What the gateway found in the tools its upstreams offer
/// ([`Gateway::tool_warnings`]) that [`warn`] has not already said from the
/// config alone.
pub fn tool_findings(cfg: &Config, gw: &Gateway) -> Vec<String> {
    let said: HashSet<String> = cfg.warnings().into_iter().collect();
    let mut findings = gw.tool_warnings();
    findings.retain(|finding| !said.contains(finding));
    findings
}

/// Build the upstream transport for one server (shared by `run` / `pin` /
/// `diff-tools`). HTTP transports carry the egress/SSRF policy `fetching`
/// gives, and an HTTPS one the TLS profile `tls` gives, its files read now.
/// An `oauth2` `[server.auth]` fetches its tokens as `fetching` says. A stdio
/// server gets its brokered credentials injected into the child env (the
/// token-broker path — the client's bearer is never passed through), each
/// read now from where its `[server.env]` says, and none of the variables in
/// `withheld`, which MCPdef reads secrets from
/// ([`Config::secret_vars`](crate::config::Config::secret_vars)).
pub async fn build_transport(
    s: &ServerConfig,
    fetching: &Fetching,
    tls: &TlsSettings,
    withheld: &[String],
) -> Result<Box<dyn Transport>> {
    Ok(match s.transport.as_str() {
        "stdio" => {
            let env = read_env(s).await?;
            Box::new(
                StdioChild::spawn_withholding(&s.command, &env, withheld)
                    .with_context(|| format!("spawning upstream '{}'", s.id))?,
            )
        }
        "streamable-http" => {
            let url = s
                .url
                .clone()
                .with_context(|| format!("server '{}': streamable-http needs a `url`", s.id))?;
            Box::new(http(s, HttpClient::streamable(url)?, fetching, tls).await?)
        }
        "sse" => {
            let url = s
                .url
                .clone()
                .with_context(|| format!("server '{}': sse needs a `url`", s.id))?;
            Box::new(http(s, HttpClient::legacy_sse(url)?, fetching, tls).await?)
        }
        "wasm" => {
            // In-path WASM sandbox: run an untrusted module with fuel + memory caps
            // and zero ambient capabilities (no fs/net/clock). No egress policy
            // applies — a sandboxed module has no network.
            let path = s
                .wasm_path()
                .with_context(|| format!("server '{}': wasm needs a `wasm` module path", s.id))?;
            Box::new(
                WasmUpstream::from_file(path, s.sandbox_limits())
                    .with_context(|| format!("loading wasm upstream '{}' from {path}", s.id))?,
            )
        }
        "wasm-component" => {
            // Component-model sandbox: run a `wasm32-wasip2` component under a
            // capability-scoped WASI. The only host capability is outbound TCP,
            // gated by the per-destination egress allowlist (default deny-all).
            let path = s.wasm_path().with_context(|| {
                format!(
                    "server '{}': wasm-component needs a `wasm` component path",
                    s.id
                )
            })?;
            let allow = s
                .egress_allow()
                .map_err(|e| anyhow::anyhow!(e))
                .with_context(|| format!("server '{}': invalid egress allowlist", s.id))?;
            Box::new(
                WasmComponentUpstream::from_file(path, s.sandbox_limits(), allow)
                    .await
                    .with_context(|| {
                        format!("loading wasm component upstream '{}' from {path}", s.id)
                    })?,
            )
        }
        other => anyhow::bail!("server '{}': unknown transport '{other}'", s.id),
    })
}

/// What `s`'s `[server.env]` sets, each value read now from where it says, for
/// a spawn. Each is read off the async workers ([`read_secret`]): a value a
/// command writes can take seconds, and a file can sit on a slow mount. An
/// error names the variable and where its value comes from, never a value.
async fn read_env(s: &ServerConfig) -> Result<Vec<(String, SecretString)>> {
    let mut env = Vec::with_capacity(s.env.len());
    for (name, value) in &s.env {
        match read_secret(value).await {
            Ok(value) => env.push((name.clone(), value)),
            Err(e) => anyhow::bail!("server '{}': [server.env] {name}: {e}", s.id),
        }
    }
    Ok(env)
}

/// An HTTP upstream's client, with its egress policy, its `[server.auth]`
/// credentials, and for HTTPS its TLS profile and any `connect_to`, as
/// [`HttpSettings`] reads them.
async fn http(
    s: &ServerConfig,
    client: HttpClient,
    fetching: &Fetching,
    tls: &TlsSettings,
) -> Result<HttpClient> {
    HttpSettings::read(s, fetching, tls).await?.give(client)
}

/// What an HTTP upstream's client is given: its egress policy, its
/// `[server.auth]` credentials, and for HTTPS its TLS profile and any
/// `connect_to`. Read once, they are given to each client made from them,
/// which share the credentials: an `oauth2` token fetched for one is the
/// others' too.
struct HttpSettings {
    egress: EgressPolicy,
    auth: Option<Arc<dyn RequestAuth>>,
    tls: Option<TlsProfile>,
    connect_to: Option<IpAddr>,
}

impl HttpSettings {
    /// `s`'s, read now. The credentials and the profile are read off the
    /// async workers: a secret a command writes can take seconds. An `oauth2`
    /// token is fetched when the first request needs it, through the egress
    /// guard with the gateway's own TLS profile, as `fetching` says.
    async fn read(s: &ServerConfig, fetching: &Fetching, tls: &TlsSettings) -> Result<Self> {
        let auth: Option<Arc<dyn RequestAuth>> = match s.credentials() {
            None => None,
            Some(Err(e)) => anyhow::bail!("server '{}': [server.auth] {e}", s.id),
            Some(Ok(UpstreamAuth::Static(credential))) => {
                Some(Arc::new(StaticAuth::read(credential).await.with_context(
                    || format!("server '{}': [server.auth]", s.id),
                )?))
            }
            Some(Ok(UpstreamAuth::OAuth2(grant))) => Some(Arc::new(TokenAuth::new(
                grant,
                fetching.egress,
                fetching.tls.clone(),
            ))),
        };
        let mut settings = HttpSettings {
            egress: fetching.egress,
            auth,
            tls: None,
            connect_to: None,
        };
        if !s.is_https() {
            return Ok(settings);
        }
        // The default profile is the one a client already has: Mozilla's
        // roots alone, with nothing to read.
        if *tls != TlsSettings::default() {
            let profile = tls
                .load_async()
                .await
                .with_context(|| format!("server '{}': reading its TLS profile", s.id))?;
            settings.tls = Some(profile);
        }
        settings.connect_to = s.connect_to().map_err(anyhow::Error::msg)?;
        Ok(settings)
    }

    /// `client`, given them. Each must be given before its first send.
    fn give(&self, client: HttpClient) -> Result<HttpClient> {
        let mut client = client.with_egress(self.egress);
        if let Some(auth) = &self.auth {
            client = client.with_auth(Arc::clone(auth));
        }
        if let Some(profile) = &self.tls {
            client = client.with_tls(profile.clone())?;
        }
        if let Some(ip) = self.connect_to {
            client = client.with_connect_to(ip);
        }
        Ok(client)
    }
}

/// A `[[server]]` entry, as `mcpdef conform --server` opens it: as the
/// gateway opens it, a connection of its own for each probe. Its environment,
/// its credentials and its TLS profile are read once, when it is made: a
/// secret a command writes is not asked for again for each.
pub struct Probing {
    target: mcpdef_conform::Target,
    binding: Option<Binding>,
    opening: Opening,
}

/// How each connection to the entry is opened.
enum Opening {
    /// Spawned, with its environment, and none of the variables MCPdef reads
    /// secrets from.
    Stdio {
        command: Vec<String>,
        env: Vec<(String, SecretString)>,
        withheld: Vec<String>,
    },
    /// Reached, with what [`HttpSettings`] gives a client.
    Http { url: String, settings: HttpSettings },
}

impl Probing {
    /// `s`, as `cfg` has the gateway open it: over stdio or HTTP. A `wasm` or
    /// `wasm-component` module runs in MCPdef's own sandbox, where conform
    /// does not reach it.
    pub async fn new(cfg: &Config, s: &ServerConfig) -> Result<Probing> {
        match s.transport.as_str() {
            "stdio" => Ok(Probing {
                target: mcpdef_conform::Target::Stdio {
                    command: crate::redact::redact_command(&s.command),
                },
                binding: None,
                opening: Opening::Stdio {
                    command: s.command.clone(),
                    env: read_env(s).await?,
                    withheld: cfg.secret_vars(),
                },
            }),
            transport @ ("streamable-http" | "sse") => {
                let url = s
                    .url
                    .clone()
                    .with_context(|| format!("server '{}': {transport} needs a `url`", s.id))?;
                let settings =
                    HttpSettings::read(s, &Fetching::of(cfg), &cfg.upstream_tls(s)).await?;
                Ok(Probing {
                    target: mcpdef_conform::Target::Http {
                        url: crate::redact::redact_url(&url).into_owned(),
                    },
                    // As the gateway reaches it: the bridge alone, or
                    // Streamable HTTP falling back to it.
                    binding: (transport == "sse").then_some(Binding::Sse),
                    opening: Opening::Http { url, settings },
                })
            }
            transport @ ("wasm" | "wasm-component") => anyhow::bail!(
                "server '{}': conform probes a server over stdio or HTTP, and a {transport} \
                 module runs in MCPdef's own sandbox, where conform does not reach it",
                s.id
            ),
            other => anyhow::bail!("server '{}': unknown transport '{other}'", s.id),
        }
    }

    /// What the report says was probed: the entry's command, each argument
    /// with a credential's shape masked, or its URL, each secret in it masked.
    pub fn target(&self) -> &mcpdef_conform::Target {
        &self.target
    }

    /// The binding the gateway reaches it by from the first request: the
    /// 2024-11-05 bridge for `transport = "sse"`, and otherwise whichever
    /// the first answer settles on.
    pub fn binding(&self) -> Option<Binding> {
        self.binding
    }
}

impl mcpdef_conform::Dial for Probing {
    async fn dial(&self, binding: Option<Binding>) -> Result<mcpdef_conform::Connection, String> {
        let opened = match &self.opening {
            Opening::Stdio {
                command,
                env,
                withheld,
            } => StdioChild::spawn_withholding(command, env, withheld)
                .map(mcpdef_conform::Connection::Stdio)
                .map_err(anyhow::Error::from),
            Opening::Http { url, settings } => mcpdef_conform::http_client(url, binding)
                .map_err(anyhow::Error::from)
                .and_then(|client| settings.give(client))
                .map(mcpdef_conform::Connection::Http),
        };
        opened.map_err(|e| crate::redact::redact_urls(&format!("{e:#}")).into_owned())
    }
}

/// The upstream `s` names in `cfg`, as the gateway keeps it running: opened
/// afresh from the entry for its first start and for every restart, so a
/// stdio server is spawned again and its environment read again, and an
/// HTTPS server's TLS files are read again.
pub fn supervised(cfg: &Config, s: &ServerConfig) -> Supervised {
    let tls = cfg.upstream_tls(s);
    Supervised {
        id: s.id.clone(),
        options: UpstreamOptions {
            spec: s.spec,
            max_inflight: s.max_inflight(),
            trip_after: s.trip_after(),
            tls_verify_disabled: s.is_https() && tls.insecure_skip_verify,
            credentials: s.auth.is_some(),
            isolation: s.isolation,
            instances: s.instance_limits(),
        },
        connect: opener(cfg, s),
    }
}

/// How to open `s` afresh, as `cfg` describes it: for its first start and
/// for every restart, and for the commands that list its tools. Each builds a
/// new transport from the config, so a stdio server is spawned again and its
/// environment read again.
pub fn opener(cfg: &Config, s: &ServerConfig) -> Connect {
    let (s, fetching, tls, withheld) = (
        Arc::new(s.clone()),
        Arc::new(Fetching::of(cfg)),
        Arc::new(cfg.upstream_tls(s)),
        Arc::new(cfg.secret_vars()),
    );
    Arc::new(move || {
        let (s, fetching, tls, withheld) = (
            Arc::clone(&s),
            Arc::clone(&fetching),
            Arc::clone(&tls),
            Arc::clone(&withheld),
        );
        Box::pin(async move { build_transport(&s, &fetching, &tls, &withheld).await })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn probing(server: &str) -> Result<Probing> {
        let cfg = Config::parse(&format!("[gateway]\n\n[[server]]\nid = \"x\"\n{server}")).unwrap();
        Probing::new(&cfg, &cfg.servers[0]).await
    }

    /// What `mcpdef conform --server` says it probed, and the binding it
    /// reaches it by from the first request, as the gateway does.
    #[tokio::test]
    async fn a_configured_server_is_shown_with_its_secrets_masked() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let stdio = probing(&format!(
            "transport = \"stdio\"\ncommand = [\"server\", \"--token\", {token:?}]\n"
        ))
        .await
        .unwrap();
        assert_eq!(
            *stdio.target(),
            mcpdef_conform::Target::Stdio {
                command: vec!["server".into(), "--token".into(), "***".into()]
            }
        );
        assert_eq!(stdio.binding(), None);

        let http = probing(
            "transport = \"streamable-http\"\nurl = \"http://mcpdef:hunter2@127.0.0.1:9/mcp\"\n",
        )
        .await
        .unwrap();
        assert_eq!(
            *http.target(),
            mcpdef_conform::Target::Http {
                url: "http://***:***@127.0.0.1:9/mcp".into()
            }
        );
        assert_eq!(http.binding(), None);

        let sse = probing("transport = \"sse\"\nurl = \"http://127.0.0.1:9/sse\"\n")
            .await
            .unwrap();
        assert_eq!(sse.binding(), Some(Binding::Sse));

        let Err(e) = probing("transport = \"wasm\"\nwasm = \"server.wasm\"\n").await else {
            panic!("a wasm module is not probed");
        };
        assert!(
            e.to_string()
                .contains("a wasm module runs in MCPdef's own sandbox"),
            "{e}"
        );
    }
}
