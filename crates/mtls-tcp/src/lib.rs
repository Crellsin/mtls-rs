//! Raw TCP convenience wrapper over the `mtls-core` bounded accept loop.
//!
//! [`TcpServer`] binds a listener and hands out verified `(PeerInfo, TlsStream)` pairs. All
//! verification (IP check before TLS, TLS 1.3 handshake with client certificates, pins, CRLs)
//! happens in `mtls-core`; this crate adds none of its own. Clients use [`Client`] directly.

use mtls_core::tokio_rustls::server::TlsStream;
pub use mtls_core::{Client, PeerInfo, Server};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream, ToSocketAddrs},
    sync::mpsc::Receiver,
};

/// A bound TCP listener that yields only fully verified mTLS connections.
pub struct TcpServer {
    addr: SocketAddr,
    rx: Receiver<(PeerInfo, TlsStream<TcpStream>)>,
}

impl TcpServer {
    /// Bind `addr` and start the core accept loop (must be called inside a Tokio runtime).
    pub async fn bind(addr: impl ToSocketAddrs, server: Arc<Server>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        Ok(Self {
            addr,
            rx: server.spawn_accept_loop(listener),
        })
    }

    /// Next verified connection, or `None` once the accept loop has stopped.
    pub async fn accept(&mut self) -> Option<(PeerInfo, TlsStream<TcpStream>)> {
        self.rx.recv().await
    }

    /// The bound local address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
}
