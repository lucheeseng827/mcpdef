// SPDX-License-Identifier: Apache-2.0
//! How conform opens each connection to the server.

use crate::Target;
use mcpdef_transport::{Binding, HttpClient, StdioChild, TransportError};
use std::future::Future;

/// A connection, opened, that conform probes over.
pub enum Connection {
    /// A stdio server, started.
    Stdio(StdioChild),
    /// An HTTP client, its first request not yet sent.
    Http(HttpClient),
}

/// How conform opens a connection to the server, once for each probe: as a
/// [`Target`] names it ([`Plain`]), or as a caller opens it, with what it
/// needs to reach it: a configured server's environment, its credentials,
/// its TLS, say.
pub trait Dial: Sync {
    /// A new connection. Over HTTP, by `binding` when it is given, and
    /// otherwise by the one its first request settles on, as
    /// [`http_client`] has it. An error says why there is none.
    fn dial(
        &self,
        binding: Option<Binding>,
    ) -> impl Future<Output = Result<Connection, String>> + Send;
}

/// The server as a [`Target`] names it, opened with nothing more: a command
/// started with the environment conform has, an endpoint reached with no
/// credentials.
pub struct Plain<'t>(pub &'t Target);

impl Dial for Plain<'_> {
    async fn dial(&self, binding: Option<Binding>) -> Result<Connection, String> {
        match self.0 {
            Target::Stdio { command } => StdioChild::spawn(command).map(Connection::Stdio),
            Target::Http { url } => http_client(url, binding).map(Connection::Http),
        }
        .map_err(|e| e.to_string())
    }
}

/// A client for `url`, by `binding` when it is given: Streamable HTTP alone,
/// or the 2024-11-05 HTTP+SSE bridge. Otherwise Streamable HTTP, falling back
/// to the bridge as [`HttpClient::streamable`] does.
pub fn http_client(url: &str, binding: Option<Binding>) -> Result<HttpClient, TransportError> {
    match binding {
        None => HttpClient::streamable(url),
        Some(Binding::Streamable) => HttpClient::streamable_only(url),
        Some(Binding::Sse) => HttpClient::legacy_sse(url),
    }
}
