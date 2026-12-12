//! tonic 0.14 adapter: serve and call gRPC over connections verified by `mtls-core`.
//!
//! [`incoming`] feeds tonic's `serve_with_incoming` from the core bounded accept loop, so every
//! connection tonic sees already passed the socket-IP allow-list (before any TLS byte), the
//! TLS 1.3 handshake with chain and CRL verification, and the SPKI pin check. Each request carries
//! that connection's [`PeerInfo`] in its extensions. [`connect`] builds a tonic `Channel` whose
//! connections are dialed by [`Client::connect`]. [`MtlsInterceptor`] re-checks a policy per
//! request (defense in depth). tonic's own TLS features are not used.
//!
//! gRPC requires HTTP/2 negotiated by ALPN (grpc-go, for one, refuses without it): set
//! `alpn: vec![ALPN_H2.to_vec()]` on both the [`Server`] and the [`Client`] policy.
//!
//! ```no_run
//! # use mtls_core::{Client, Identity, Policy, Server, Trust};
//! use mtls_grpc::{connect, incoming, MtlsInterceptor, ALPN_H2};
//! use std::sync::Arc;
//! use tonic::service::interceptor::InterceptedService;
//!
//! # async fn run(server_id: Identity, client_id: Identity, trust: Trust)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! let h2 = || Policy { alpn: vec![ALPN_H2.to_vec()], ..Policy::default() };
//! let server = Arc::new(Server::new(server_id, trust.clone(), h2())?);
//! let listener = tokio::net::TcpListener::bind("0.0.0.0:50051").await?;
//! let (_, health) = tonic_health::server::health_reporter(); // any tonic service
//! tokio::spawn(
//!     tonic::transport::Server::builder()
//!         .add_service(InterceptedService::new(health, MtlsInterceptor::new(Policy::default())))
//!         .serve_with_incoming(incoming(listener, server)),
//! );
//!
//! let client = Arc::new(Client::new(client_id, trust, h2())?);
//! let channel = connect(client, "localhost".into(), 50051).await?;
//! # Ok(())
//! # }
//! ```
//!
//! `Server::builder().add_service` needs tonic's `router` feature (on by default).

use hyper_util::rt::TokioIo;
use mtls_core::tokio_rustls::server::TlsStream;
use mtls_core::{Client, PeerInfo, Policy, Server};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_stream::{wrappers::ReceiverStream, Stream, StreamExt};
use tonic::{
    service::Interceptor,
    transport::{server::Connected, Channel, Endpoint},
    Request, Status,
};

/// The ALPN protocol id for HTTP/2, which gRPC runs on.
pub const ALPN_H2: &[u8] = b"h2";

/// A verified mTLS connection; tonic copies its [`PeerInfo`] into every request's extensions.
pub struct MtlsStream {
    inner: TlsStream<TcpStream>,
    peer: PeerInfo,
}

impl Connected for MtlsStream {
    type ConnectInfo = PeerInfo;

    fn connect_info(&self) -> PeerInfo {
        self.peer.clone()
    }
}

impl AsyncRead for MtlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MtlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Verified connections from `listener`, for tonic's `serve_with_incoming`.
///
/// Runs [`Server::spawn_accept_loop`]: rejected connections never reach tonic, and the loop
/// stops when tonic drops the stream. The stream never yields an error.
///
/// # Panics
///
/// Outside a Tokio runtime, or if the server's `max_pending_handshakes` is 0.
pub fn incoming(
    listener: TcpListener,
    server: Arc<Server>,
) -> impl Stream<Item = Result<MtlsStream, io::Error>> {
    ReceiverStream::new(server.spawn_accept_loop(listener))
        .map(|(peer, inner)| Ok(MtlsStream { inner, peer }))
}

/// Per-request [`Policy`] check on the connection's [`PeerInfo`]; wrap a service with
/// `InterceptedService::new(svc, MtlsInterceptor::new(policy))`.
///
/// Defense in depth: [`incoming`] already enforced the [`Server`]'s policy on every connection.
/// The interceptor fails closed if a service is ever served without [`incoming`] (no
/// `PeerInfo`: `UNAUTHENTICATED`) and lets one service apply a stricter IP allow-list or pin
/// set than the server (`PERMISSION_DENIED`). Only `allowed_networks` and `spki_pins` are
/// consulted. On success the `PeerInfo` stays in the request extensions for handlers.
#[derive(Clone, Debug)]
pub struct MtlsInterceptor {
    policy: Arc<Policy>,
}

impl MtlsInterceptor {
    /// Enforce `policy` on every request.
    pub fn new(policy: Policy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }
}

impl Interceptor for MtlsInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let peer = request
            .extensions()
            .get::<PeerInfo>()
            .ok_or_else(|| Status::unauthenticated("no verified client certificate"))?;
        let denied = |_| Status::permission_denied("client not authorized");
        self.policy
            .check_ip(peer.remote_addr.ip())
            .map_err(denied)?;
        self.policy.check_pin(&peer.spki_sha256).map_err(denied)?;
        Ok(request)
    }
}

/// A tonic [`Channel`] to `host:port` whose connections (and reconnections) are made by
/// [`Client::connect`], so the client's policy, certificate and server verification apply.
///
/// `host` is a bare DNS name or IP literal (no brackets, no IPv6 zone id).
///
/// The endpoint URI is `http://`: TLS is done by `client`, and tonic must not attempt its own.
pub async fn connect(
    client: Arc<Client>,
    host: String,
    port: u16,
) -> Result<Channel, tonic::transport::Error> {
    // IPv6 literals need brackets in a URI authority.
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    Endpoint::from_shared(format!("http://{authority}:{port}"))?
        .connect_with_connector(tower::service_fn(move |_| {
            let (client, host) = (client.clone(), host.clone());
            // The tonic `Uri` only supplies `:authority`; the dial target is always `host:port`.
            async move {
                let (_, tls) = client.connect(&host, port).await?;
                Ok::<_, mtls_core::Error>(TokioIo::new(tls))
            }
        }))
        .await
}
