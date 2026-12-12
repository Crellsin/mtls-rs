#![doc = include_str!("../README.md")]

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
