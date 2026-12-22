// SPDX-License-Identifier: Apache-2.0
//! Who a request is from: what its transport established, and what a call's
//! audit records and RBAC gate make of it.

use axum::http::HeaderMap;
use mcpdef_auth::Principal;
use mcpdef_policy::Rbac;
use mcpdef_transport::Along;
use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use tokio::sync::watch;

/// Who a request is from, as its transport established it: the bearer token
/// it carried, the client certificate it came with, and where from.
#[derive(Clone, Debug, Default)]
pub struct Caller {
    /// The bearer token the listener validated, if the request carried one
    /// `[gateway.auth]` takes.
    pub principal: Option<Principal>,
    /// The identity the client's certificate gives, as `[gateway.tls.client_auth]`
    /// reads it, if the listener asked for one and the client presented one.
    pub certificate: Option<String>,
    /// The client's address, on a network listener.
    pub peer: Option<SocketAddr>,
    /// The W3C trace context the request's transport carried (a
    /// `traceparent` header): its trace and the caller's span. A request's
    /// own `_meta` names the one its records keep before this.
    pub trace: Option<(String, String)>,
    /// The `Mcp-Param-{Name}` headers a 2026-07-28 `tools/call` carried that
    /// no annotation of its tool names. Its upstream is sent them as they
    /// came, as the revision has an intermediary forward a header it does not
    /// recognise.
    pub param_headers: HeaderMap,
    /// Where a `tools/call`'s own messages go while it runs, if its transport
    /// can carry them to the client: its progress, under the client's token,
    /// and the log messages in its upstream's answer. None for a caller that
    /// is answered with the result alone.
    pub along: Option<Along>,
    /// What says the caller gave up on a `tools/call`, if its transport can
    /// tell: a 2026-07-28 client that closed its stream or connection, or a
    /// stdio client's `notifications/cancelled`. The call then stops, its
    /// upstream is told in the way its revision cancels, and it is recorded
    /// as the gates decided it, under `rule = "cancelled"`. None for a caller
    /// whose call runs to its end whatever it does.
    pub cancel: Option<Cancellation>,
    /// The SHA-256 of the client key the caller came with, if it came with
    /// one the gateway issued (`[[key]]`). A listen stream it opens ends when
    /// a reload no longer issues that key.
    pub key: Option<[u8; 32]>,
}

/// A caller giving up on its call. Every clone hears it, and one that asks
/// after the caller gave up hears it too.
#[derive(Clone, Debug)]
pub struct Cancellation(Arc<watch::Sender<bool>>);

impl Default for Cancellation {
    fn default() -> Self {
        Cancellation(Arc::new(watch::channel(false).0))
    }
}

impl Cancellation {
    /// Give up on the call.
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    /// Whether the call has been given up on.
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Done once the call is given up on, and pending until then.
    pub async fn cancelled(&self) {
        let mut given_up = self.0.subscribe();
        // This clone keeps the sender, so the wait ends only when it is told.
        let _ = given_up.wait_for(|cancelled| *cancelled).await;
    }

    /// What gives up on the call when it is dropped, unless disarmed first:
    /// held by a handler that its client's going drops mid-call.
    pub fn on_drop(&self) -> CancelOnDrop {
        CancelOnDrop(Some(self.clone()))
    }

    /// Whether `other` is this cancellation, not another one.
    pub fn same(&self, other: &Cancellation) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// See [`Cancellation::on_drop`].
#[derive(Debug)]
pub struct CancelOnDrop(Option<Cancellation>);

impl CancelOnDrop {
    /// Keep the call going after all: its handler finished with it.
    pub fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            cancel.cancel();
        }
    }
}

/// The `Mcp-Param-*` headers of a caller no transport header came with: none.
static NO_PARAM_HEADERS: LazyLock<HeaderMap> = LazyLock::new(HeaderMap::new);

/// The issuer of a principal a client key names: the gateway itself. No
/// URL, so no identity provider's issuer can be it.
pub(crate) const GATEWAY_ISSUER: &str = "mcpdef";

/// A client key the gateway issued (`[[key]]`): its caller's name, its
/// SHA-256, and the roles it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedKey {
    pub name: String,
    pub digest: [u8; 32],
    pub roles: Vec<String>,
}

/// The caller the client key `token` is, among `keys`: `key:<name>` in its
/// records, holding its roles. Found by the token's SHA-256, compared in
/// constant time.
pub fn issued(keys: &[IssuedKey], token: &str) -> Option<Principal> {
    let digest = key_digest(token);
    let key = keys
        .iter()
        .find(|key| mcpdef_auth::same(&digest, &key.digest))?;
    Some(Principal {
        subject: key.name.clone(),
        scopes: Vec::new(),
        roles: key.roles.clone(),
        client_id: None,
        issuer: GATEWAY_ISSUER.to_string(),
    })
}

/// The SHA-256 a client key `token` is issued under.
pub fn key_digest(token: &str) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(token.as_bytes()).into()
}

/// What a call's audit records say of who made it, and what its RBAC gate
/// judges.
///
/// The subject is the token's when the request carried one, and the
/// certificate's otherwise. A certificate behind a token is recorded as the
/// `actor`: the workload the token's subject called through.
#[derive(Clone)]
pub(crate) struct Who<'c> {
    /// The records' `agent`: the token's subject (`sub:…`), or the client
    /// key's name (`key:…`), else the certificate's identity (`cert:…`), else
    /// the name of a caller no credential names, such as a stdio client.
    pub(crate) agent: String,
    /// The records' `actor`: the certificate's identity, behind a token.
    pub(crate) actor: Option<String>,
    /// The records' `peer`: the client's address.
    pub(crate) peer: Option<String>,
    /// The records' `trace_id` and `parent_id`: the trace the request was
    /// part of, and the caller's span in it.
    pub(crate) trace: Option<(String, String)>,
    /// The `Mcp-Param-*` headers its upstream is sent as they came
    /// ([`Caller::param_headers`]).
    pub(crate) param_headers: &'c HeaderMap,
    /// Where a call's own messages go ([`Caller::along`]).
    pub(crate) along: Option<&'c Along>,
    /// What says the caller gave up on its call ([`Caller::cancel`]).
    pub(crate) cancel: Option<&'c Cancellation>,
    /// The records' `instance`: for a request to a per-caller server, the
    /// caller's instance that served it ([`Who::served_by`]).
    pub(crate) instance: Option<String>,
    subject: Subject<'c>,
}

/// Who a per-caller server keeps an instance for ([`Who::caller_key`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum CallerKey {
    /// A token's subject, at the issuer that minted it: a client key's name,
    /// at the gateway, among them.
    Token { issuer: String, subject: String },
    /// A client certificate's identity, with no token.
    Certificate(String),
}

/// Whose grants the RBAC gate judges.
#[derive(Clone)]
enum Subject<'c> {
    /// No credential named the caller: the gate lets it by.
    None,
    /// A token's scopes and roles.
    Token(&'c Principal),
    /// A certificate's identity: the roles `[[identity.cert_map]]` gives it.
    Certificate(&'c str),
}

impl<'c> Who<'c> {
    /// Who `caller` is, or `unnamed()` when no credential names it.
    pub(crate) fn of(caller: &'c Caller, unnamed: impl FnOnce() -> String) -> Self {
        let certificate = caller.certificate.as_deref();
        let (agent, actor, subject) = match (&caller.principal, certificate) {
            (Some(p), _) => (
                match p.issuer == GATEWAY_ISSUER {
                    true => format!("key:{}", p.subject),
                    false => format!("sub:{}", p.subject),
                },
                certificate.map(|id| format!("cert:{id}")),
                Subject::Token(p),
            ),
            (None, Some(id)) => (format!("cert:{id}"), None, Subject::Certificate(id)),
            (None, None) => (unnamed(), None, Subject::None),
        };
        Who {
            agent,
            actor,
            peer: caller.peer.map(|addr| addr.to_string()),
            trace: caller.trace.clone(),
            param_headers: &caller.param_headers,
            along: caller.along.as_ref(),
            cancel: caller.cancel.as_ref(),
            instance: None,
            subject,
        }
    }

    /// A caller no credential names, recorded as `agent`: the gateway
    /// itself, or a stdio client.
    pub(crate) fn named(agent: impl Into<String>) -> Self {
        Who {
            agent: agent.into(),
            actor: None,
            peer: None,
            trace: None,
            param_headers: &NO_PARAM_HEADERS,
            along: None,
            cancel: None,
            instance: None,
            subject: Subject::None,
        }
    }

    /// This caller, its requests served by `instance`, a per-caller server's
    /// instance of its own, or by no instance: what its records name. This
    /// one as it is, unless that changes it, so that a request to a shared
    /// server copies nothing.
    pub(crate) fn served_by(&self, instance: Option<String>) -> Cow<'_, Self> {
        match (instance, &self.instance) {
            (None, None) => Cow::Borrowed(self),
            (instance, _) => Cow::Owned(Who {
                instance,
                ..self.clone()
            }),
        }
    }

    /// Who a per-caller server keeps an instance for: the token's subject, at
    /// the issuer that minted it, else the client certificate's identity.
    /// `None` when no credential names the caller.
    pub(crate) fn caller_key(&self) -> Option<CallerKey> {
        match self.subject {
            Subject::None => None,
            Subject::Token(p) => Some(CallerKey::Token {
                issuer: p.issuer.clone(),
                subject: p.subject.clone(),
            }),
            Subject::Certificate(id) => Some(CallerKey::Certificate(id.to_string())),
        }
    }

    /// What the RBAC gate judges: the subject's roles and scopes, or `None`
    /// for a caller no credential names, whom the gate lets by. A
    /// certificate no `[[identity.cert_map]]` entry maps holds no role.
    pub(crate) fn grants<'a>(&'a self, rbac: &'a Rbac) -> Option<Vec<&'a str>> {
        match self.subject {
            Subject::None => None,
            Subject::Token(p) => Some(p.grants_subjects().collect()),
            Subject::Certificate(identity) => Some(rbac.certificate_roles(identity).collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> Principal {
        Principal {
            subject: "alice".into(),
            scopes: vec!["read".into()],
            roles: vec!["dev".into()],
            client_id: None,
            issuer: "https://idp.test".into(),
        }
    }

    #[test]
    fn the_token_is_the_subject_and_the_certificate_behind_it_the_actor() {
        let mut rbac = Rbac::new();
        rbac.map_certificates("spiffe://acme/ci/*", vec!["ci".into()]);
        let trace = (
            "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            "00f067aa0ba902b7".to_string(),
        );
        let both = Caller {
            principal: Some(alice()),
            certificate: Some("spiffe://acme/ci/bot".into()),
            peer: Some("203.0.113.7:51234".parse().unwrap()),
            trace: Some(trace.clone()),
            ..Caller::default()
        };
        let who = Who::of(&both, || unreachable!());
        assert_eq!(who.agent, "sub:alice");
        assert_eq!(who.actor.as_deref(), Some("cert:spiffe://acme/ci/bot"));
        assert_eq!(who.peer.as_deref(), Some("203.0.113.7:51234"));
        assert_eq!(who.trace, Some(trace), "the records keep its trace");
        assert_eq!(Who::named("agent:x").trace, None);
        assert_eq!(who.grants(&rbac), Some(vec!["read", "dev"]));

        let certificate = Caller {
            principal: None,
            ..both.clone()
        };
        let who = Who::of(&certificate, || unreachable!());
        assert_eq!(who.agent, "cert:spiffe://acme/ci/bot");
        assert_eq!(who.actor, None);
        assert_eq!(who.grants(&rbac), Some(vec!["ci"]));

        // A certificate no entry maps holds no role, never a default one.
        let unmapped = Caller {
            certificate: Some("spiffe://acme/web/app".into()),
            ..Caller::default()
        };
        assert_eq!(
            Who::of(&unmapped, || unreachable!()).grants(&rbac),
            Some(vec![])
        );

        let anonymous = Caller::default();
        let nobody = Who::of(&anonymous, || "agent:claude".into());
        assert_eq!(nobody.agent, "agent:claude");
        assert_eq!((&nobody.actor, &nobody.peer), (&None, &None));
        assert_eq!(nobody.grants(&rbac), None);
    }

    /// Who a per-caller server keeps an instance for: the token's subject at
    /// its issuer, before a certificate behind it; a client key's name at the
    /// gateway; a certificate's identity alone; and no one, for a caller no
    /// credential names.
    #[test]
    fn a_caller_is_its_tokens_subject_at_its_issuer_else_its_certificate() {
        let token = |issuer: &str, subject: &str| CallerKey::Token {
            issuer: issuer.into(),
            subject: subject.into(),
        };
        let both = Caller {
            principal: Some(alice()),
            certificate: Some("spiffe://acme/ci/bot".into()),
            ..Caller::default()
        };
        assert_eq!(
            Who::of(&both, || unreachable!()).caller_key(),
            Some(token("https://idp.test", "alice"))
        );
        // Another issuer's `alice` is another caller.
        let other = Caller {
            principal: Some(Principal {
                issuer: "https://other.test".into(),
                ..alice()
            }),
            ..Caller::default()
        };
        assert_ne!(
            Who::of(&other, || unreachable!()).caller_key(),
            Who::of(&both, || unreachable!()).caller_key()
        );
        let keyed = Caller {
            principal: issued(
                &[IssuedKey {
                    name: "ci-bot".into(),
                    digest: key_digest("k"),
                    roles: vec![],
                }],
                "k",
            ),
            ..Caller::default()
        };
        assert_eq!(
            Who::of(&keyed, || unreachable!()).caller_key(),
            Some(token(GATEWAY_ISSUER, "ci-bot"))
        );
        let certified = Caller {
            certificate: Some("spiffe://acme/ci/bot".into()),
            ..Caller::default()
        };
        assert_eq!(
            Who::of(&certified, || unreachable!()).caller_key(),
            Some(CallerKey::Certificate("spiffe://acme/ci/bot".into()))
        );
        assert_eq!(
            Who::of(&Caller::default(), || "agent:claude".into()).caller_key(),
            None
        );
        assert_eq!(Who::named("agent:x").caller_key(), None);
        let named = Who::named("agent:x");
        let served = named.served_by(Some("7".into()));
        assert_eq!(served.instance.as_deref(), Some("7"));
        assert!(matches!(named.served_by(None), Cow::Borrowed(_)));
        assert_eq!(served.served_by(None).instance, None);
    }
}
