//! Actix-web adapter: identify the client from the TLS session, never from request headers.
//!
//! actix owns the accept loop and the TLS handshake, so the only trustworthy facts about a
//! request are the peer certificate rustls verified during the handshake and the socket peer
//! address. [`on_connect`] captures both once per connection as a [`PeerInfo`]; [`MtlsGuard`]
//! applies the [`Policy`] IP allow-list and SPKI pins to it, and [`ClientCert`] hands it to
//! handlers. Proxy headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Client-Cert`) are
//! never read; behind a reverse proxy the checked address is the proxy's.
//!
//! ```no_run
//! # use mtls_core::{Identity, Policy, Server, Trust};
//! use actix_web::{web, App, HttpServer};
//! use mtls_actix::{on_connect, rustls_config, ClientCert, MtlsGuard};
//!
//! # async fn run(identity: Identity, trust: Trust) -> Result<(), Box<dyn std::error::Error>> {
//! let server = Server::new(identity, trust, Policy::default())?;
//! let policy = server.policy().clone();
//! HttpServer::new(move || {
//!     App::new()
//!         .wrap(MtlsGuard::new(policy.clone()))
//!         .route("/", web::get().to(|c: ClientCert| async move { c.0.subject }))
//! })
//! .on_connect(on_connect) // before any bind
//! .bind_rustls_0_23("0.0.0.0:8443", rustls_config(&server))?
//! .run()
//! .await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Limits on this path
//!
//! - actix enforces its own TLS handshake timeout (3 s default,
//!   `HttpServer::tls_handshake_timeout`) and concurrent-handshake cap (256 default,
//!   `HttpServer::max_connection_rate`); `Policy::handshake_timeout` and
//!   `Policy::max_pending_handshakes` do not apply.
//! - ALPN is owned by actix (`http/1.1`, plus `h2` with actix-web's `http2` feature);
//!   [`rustls_config`] clears it and `Policy::alpn` is ignored.
//! - The IP allow-list is checked per request, so a peer from a denied IP still completes the
//!   TLS handshake before [`MtlsGuard`] answers 403.
//! - A listener bound without TLS, or without [`on_connect`], has no [`PeerInfo`]: every request
//!   gets 403.

use actix_tls::accept::rustls_0_23::TlsStream;
use actix_web::{
    dev::{
        forward_ready, Extensions, Payload, Service, ServiceRequest, ServiceResponse, Transform,
    },
    error::ErrorForbidden,
    rt::net::TcpStream,
    Error, FromRequest, HttpRequest,
};
use mtls_core::{rustls, PeerInfo, Policy, Server};
use std::{
    any::Any,
    future::{ready, Future, Ready},
    pin::Pin,
    sync::Arc,
};

const FORBIDDEN: &str = "forbidden";

/// The server's hardened rustls config for `HttpServer::bind_rustls_0_23`, with ALPN cleared.
///
/// actix-http installs its own ALPN list (`http/1.1`, plus `h2` only when actix-web's `http2`
/// feature is on) and appends whatever the config carries, so `Policy::alpn` is ignored here.
/// A protocol actix was built without would be negotiated and then panic the worker; with
/// ALPN cleared such a client is refused at the handshake (`no_application_protocol`).
pub fn rustls_config(server: &Server) -> rustls::ServerConfig {
    let mut config = (*server.server_config()).clone();
    config.alpn_protocols.clear();
    config
}

/// `HttpServer::on_connect` callback: stores the verified [`PeerInfo`] (socket address and
/// handshake certificate) in the connection data. Inserts nothing for non-rustls connections.
pub fn on_connect(conn: &dyn Any, ext: &mut Extensions) {
    let Some(tls) = conn.downcast_ref::<TlsStream<TcpStream>>() else {
        return;
    };
    let (tcp, session) = tls.get_ref();
    match tcp
        .peer_addr()
        .ok()
        .and_then(|addr| PeerInfo::from_connection(addr, session).ok())
    {
        Some(peer) => {
            ext.insert(peer);
        }
        None => log::warn!("mTLS session without usable peer info; requests will get 403"),
    }
}

/// Middleware that answers 403 unless the connection has a [`PeerInfo`] whose socket IP and
/// SPKI pass the [`Policy`].
#[derive(Debug, Clone)]
pub struct MtlsGuard {
    policy: Arc<Policy>,
}

impl MtlsGuard {
    /// Guard requests with `policy` (usually `server.policy().clone()`).
    pub fn new(policy: Policy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }
}

impl<S, B: 'static> Transform<S, ServiceRequest> for MtlsGuard
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = MtlsGuardService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(MtlsGuardService {
            service,
            policy: self.policy.clone(),
        }))
    }
}

/// The service [`MtlsGuard`] wraps around the application (built by actix through
/// [`Transform`]; not constructed directly). Rejects with 403 before calling the inner service.
pub struct MtlsGuardService<S> {
    service: S,
    policy: Arc<Policy>,
}

impl<S, B: 'static> Service<ServiceRequest> for MtlsGuardService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let allowed = req.conn_data::<PeerInfo>().is_some_and(|p| {
            self.policy.check_ip(p.remote_addr.ip()).is_ok()
                && self.policy.check_pin(&p.spki_sha256).is_ok()
        });
        if allowed {
            Box::pin(self.service.call(req))
        } else {
            Box::pin(ready(Err(ErrorForbidden(FORBIDDEN))))
        }
    }
}

/// Extractor for the connection's verified peer; 403 when there is none.
///
/// Does not check the [`Policy`]; that is [`MtlsGuard`]'s job.
#[derive(Debug, Clone)]
pub struct ClientCert(pub PeerInfo);

impl FromRequest for ClientCert {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        ready(
            req.conn_data::<PeerInfo>()
                .cloned()
                .map(ClientCert)
                .ok_or_else(|| ErrorForbidden(FORBIDDEN)),
        )
    }
}
