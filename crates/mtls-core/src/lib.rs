#![doc = include_str!("../README.md")]

pub mod error;
pub mod peer;
pub mod policy;
#[cfg(feature = "test-util")]
pub mod test_util;

pub use error::{Error, Result};
pub use ipnetwork::IpNetwork;
pub use peer::PeerInfo;
pub use policy::{parse_pin, Policy};
pub use rustls;
pub use tokio_rustls;

use rustls::{
    client::{Resumption, WebPkiServerVerifier},
    pki_types::{
        pem::PemObject, CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName,
    },
    server::{NoServerSessionStorage, WebPkiClientVerifier},
    ClientConfig, RootCertStore, ServerConfig,
};
use std::{fmt, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, Semaphore},
    time::{sleep, timeout},
};
use tokio_rustls::{client, server, TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn pem_err(e: impl fmt::Display) -> Error {
    Error::Pem(e.to_string())
}

/// tokio-rustls wraps TLS failures in `io::Error`; unwrap them so callers see `Error::Tls`.
fn handshake_err(e: std::io::Error) -> Error {
    e.downcast::<rustls::Error>()
        .map_or_else(Error::Io, Error::Tls)
}

/// A certificate chain (leaf first) and its private key. The key is zeroized on drop.
pub struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<PrivateKeyDer<'static>>,
}

impl Identity {
    /// Parse a PEM certificate chain and a PEM private key.
    ///
    /// The caller's `key_pem` buffer is borrowed and not wiped by the library;
    /// [`Identity::from_pem_files`] wipes its own buffer.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let chain = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(pem_err)?;
        if chain.is_empty() {
            return Err(Error::Pem("no certificate found".into()));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(pem_err)?;
        Ok(Self {
            chain,
            key: Zeroizing::new(key),
        })
    }

    /// Read PEM files. On Unix, warns (never refuses) if the key file is group/world accessible.
    pub fn from_pem_files(cert_path: impl AsRef<Path>, key_path: impl AsRef<Path>) -> Result<Self> {
        let cert = std::fs::read(cert_path)?;
        let key_path = key_path.as_ref();
        let key = Zeroizing::new(std::fs::read(key_path)?);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if insecure_key_mode(std::fs::metadata(key_path)?.mode()) {
                log::warn!(
                    "private key file {} is accessible by group/others",
                    key_path.display()
                );
            }
        }
        Self::from_pem(&cert, &key)
    }
}

#[cfg(unix)]
fn insecure_key_mode(mode: u32) -> bool {
    mode & 0o077 != 0
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("chain_len", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Trusted CA roots and optional CRLs.
///
/// Without CRLs no revocation checking is performed. With CRLs, every issuer in a peer's chain
/// needs a CRL, or the chain is denied. One CRL per issuer: a second CRL from the same issuer is
/// rejected, because webpki consults only the first match and a superseded CRL would hide newer
/// revocations.
///
/// CRLs partitioned by issuing distribution point are not supported: merge them into one CRL
/// per issuer.
#[derive(Clone)]
pub struct Trust {
    roots: Arc<RootCertStore>,
    crls: Vec<CertificateRevocationListDer<'static>>,
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trust")
            .field("roots", &self.roots.len())
            .field("crls", &self.crls.len())
            .finish()
    }
}

impl Trust {
    /// Every certificate in the PEM bundle becomes a trust root.
    pub fn from_pem(ca_pem: &[u8]) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ca_pem) {
            roots.add(c.map_err(pem_err)?)?;
        }
        if roots.is_empty() {
            return Err(Error::Pem("no CA certificate found".into()));
        }
        Ok(Self {
            roots: Arc::new(roots),
            crls: Vec::new(),
        })
    }

    /// Add every CRL in a PEM bundle (root and intermediate CRLs may be concatenated).
    /// A PEM with no CRL, or a CRL whose issuer already has one in this `Trust`, is an
    /// [`Error::Pem`].
    pub fn with_crl_pem(mut self, crl_pem: &[u8]) -> Result<Self> {
        let crls = CertificateRevocationListDer::pem_slice_iter(crl_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(pem_err)?;
        if crls.is_empty() {
            return Err(Error::Pem("no CRL found".into()));
        }
        for crl in crls {
            let issuer = crl_issuer(&crl)?;
            for have in &self.crls {
                if crl_issuer(have)? == issuer {
                    return Err(Error::Pem("two CRLs from the same issuer".into()));
                }
            }
            self.crls.push(crl);
        }
        Ok(self)
    }

    /// Read a CA bundle from a file.
    pub fn from_pem_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_pem(&std::fs::read(path)?)
    }

    /// Read a PEM CRL bundle (one CRL per issuer) from a file.
    pub fn with_crl_file(self, path: impl AsRef<Path>) -> Result<Self> {
        self.with_crl_pem(&std::fs::read(path)?)
    }
}

/// Raw issuer DN of a CRL.
fn crl_issuer(crl: &CertificateRevocationListDer<'_>) -> Result<Vec<u8>> {
    use x509_parser::prelude::FromDer;
    let (_, parsed) = x509_parser::revocation_list::CertificateRevocationList::from_der(crl)
        .map_err(|_| Error::Pem("invalid CRL".into()))?;
    Ok(parsed.tbs_cert_list.issuer.as_raw().to_vec())
}

/// Server-side TLS configuration (TLS 1.3, mandatory client certificates), built once.
pub struct Server {
    config: Arc<ServerConfig>,
    policy: Policy,
}

impl Server {
    /// Build the hardened server config.
    pub fn new(identity: Identity, trust: Trust, policy: Policy) -> Result<Self> {
        let provider = provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(trust.roots, provider.clone())
            .with_crls(trust.crls)
            .enforce_revocation_expiration()
            .build()
            .map_err(|e| Error::Verifier(e.to_string()))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(identity.chain.clone(), identity.key.clone_key())?;
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.max_early_data_size = 0;
        config.alpn_protocols = policy.alpn.clone();
        Ok(Self {
            config: Arc::new(config),
            policy,
        })
    }

    /// Verify one inbound connection: IP allow-list on the socket address (before any TLS
    /// byte), TLS handshake under `handshake_timeout`, then the SPKI pin check.
    pub async fn accept(
        &self,
        stream: TcpStream,
    ) -> Result<(PeerInfo, server::TlsStream<TcpStream>)> {
        let addr = stream.peer_addr()?;
        self.policy.check_ip(addr.ip())?;
        let acceptor = TlsAcceptor::from(self.config.clone());
        let tls = timeout(self.policy.handshake_timeout, acceptor.accept(stream))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(handshake_err)?;
        let peer = PeerInfo::from_connection(addr, tls.get_ref().1)?;
        self.policy.check_pin(&peer.spki_sha256)?;
        Ok((peer, tls))
    }

    /// Run [`Server::accept`] on every connection from `listener`, each in its own task, and
    /// deliver verified connections on the returned channel. Up to `max_pending_handshakes`
    /// connections are handshaking or blocked on send, plus up to `max_pending_handshakes`
    /// verified streams buffered in the channel; beyond that, new connections wait in the
    /// kernel accept backlog. Rejected connections are logged at debug level and
    /// dropped. The loop stops, closing the listener, when the receiver is dropped.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime, or if `max_pending_handshakes` is 0.
    pub fn spawn_accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
    ) -> mpsc::Receiver<(PeerInfo, server::TlsStream<TcpStream>)> {
        let cap = self.policy.max_pending_handshakes;
        assert!(cap > 0, "Policy::max_pending_handshakes must be > 0");
        let (tx, rx) = mpsc::channel(cap);
        let slots = Arc::new(Semaphore::new(cap));
        tokio::spawn(async move {
            loop {
                let (slot, accepted) = tokio::select! {
                    biased;
                    () = tx.closed() => return,
                    next = async {
                        let slot = slots.clone().acquire_owned().await;
                        (slot, listener.accept().await)
                    } => next,
                };
                let slot = slot.expect("semaphore is never closed");
                match accepted {
                    Ok((stream, addr)) => {
                        let (server, tx) = (self.clone(), tx.clone());
                        tokio::spawn(async move {
                            match server.accept(stream).await {
                                // A failed send means the loop is shutting down: drop it.
                                Ok(conn) => drop(tx.send(conn).await),
                                Err(e) => log::debug!("rejected connection from {addr}: {e}"),
                            }
                            // Held until here so a slow receiver backs up into the listener.
                            drop(slot);
                        });
                    }
                    Err(e) => {
                        log::warn!("accept failed: {e}");
                        sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        rx
    }

    /// The shared rustls config.
    pub fn server_config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }

    /// The connection policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Client-side TLS configuration (TLS 1.3, client certificate), built once.
pub struct Client {
    config: Arc<ClientConfig>,
    policy: Policy,
}

impl Client {
    /// Build the hardened client config.
    pub fn new(identity: Identity, trust: Trust, policy: Policy) -> Result<Self> {
        let provider = provider();
        let verifier = WebPkiServerVerifier::builder_with_provider(trust.roots, provider.clone())
            .with_crls(trust.crls)
            .enforce_revocation_expiration()
            .build()
            .map_err(|e| Error::Verifier(e.to_string()))?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(identity.chain.clone(), identity.key.clone_key())?;
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        config.alpn_protocols = policy.alpn.clone();
        Ok(Self {
            config: Arc::new(config),
            policy,
        })
    }

    /// Resolve `host`, dial only allow-listed addresses (resolver order, falling through on TCP
    /// failure) and run the TLS handshake, all under `handshake_timeout`; then check pins.
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(PeerInfo, client::TlsStream<TcpStream>)> {
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| Error::InvalidServerName(host.to_owned()))?;
        let (addr, tls) = timeout(self.policy.handshake_timeout, self.dial(name, host, port))
            .await
            .map_err(|_| Error::Timeout)??;
        let peer = PeerInfo::from_connection(addr, tls.get_ref().1)?;
        self.policy.check_pin(&peer.spki_sha256)?;
        Ok((peer, tls))
    }

    async fn dial(
        &self,
        name: ServerName<'static>,
        host: &str,
        port: u16,
    ) -> Result<(SocketAddr, client::TlsStream<TcpStream>)> {
        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| Error::Dns(e.to_string()))?
            .collect();
        let first = resolved
            .first()
            .ok_or_else(|| Error::Dns(format!("no addresses for {host}")))?;
        let allowed: Vec<SocketAddr> = resolved
            .iter()
            .copied()
            .filter(|a| self.policy.check_ip(a.ip()).is_ok())
            .collect();
        if allowed.is_empty() {
            return Err(Error::IpDenied(first.ip()));
        }
        // Tries each address in order and keeps the first that connects.
        let tcp = TcpStream::connect(&allowed[..]).await?;
        let addr = tcp.peer_addr()?;
        let tls = TlsConnector::from(self.config.clone())
            .connect(name, tcp)
            .await
            .map_err(handshake_err)?;
        Ok((addr, tls))
    }

    /// The shared rustls config.
    pub fn client_config(&self) -> Arc<ClientConfig> {
        self.config.clone()
    }

    /// The connection policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestPki;

    fn policy() -> Policy {
        Policy {
            alpn: vec![b"h2".to_vec()],
            ..Policy::default()
        }
    }

    #[test]
    fn server_and_client_build_from_test_pki() {
        let pki = TestPki::new();
        Server::new(pki.server.identity(), pki.trust(), policy()).unwrap();
        Client::new(pki.client.identity(), pki.trust(), policy()).unwrap();
    }

    #[test]
    fn crl_bundle_loads_every_crl() {
        let pki = TestPki::new();
        let bundle = format!("{}\n{}", pki.crl, pki.other_ca_crl);
        let t = pki.trust().with_crl_pem(bundle.as_bytes()).unwrap();
        assert_eq!(t.crls.len(), 2);
    }

    #[test]
    fn duplicate_issuer_crls_rejected_in_one_bundle() {
        let pki = TestPki::new();
        let bundle = format!("{}\n{}", pki.crl, pki.stale_crl);
        assert!(matches!(
            pki.trust().with_crl_pem(bundle.as_bytes()).unwrap_err(),
            Error::Pem(_)
        ));
    }

    #[test]
    fn duplicate_issuer_crls_rejected_across_calls() {
        let pki = TestPki::new();
        let t = pki.trust().with_crl_pem(pki.crl.as_bytes()).unwrap();
        assert!(matches!(
            t.with_crl_pem(pki.stale_crl.as_bytes()).unwrap_err(),
            Error::Pem(_)
        ));
    }

    #[test]
    fn crl_pem_without_crl_is_error() {
        let pki = TestPki::new();
        assert!(matches!(
            pki.trust().with_crl_pem(b"").unwrap_err(),
            Error::Pem(_)
        ));
    }

    #[test]
    fn server_config_is_hardened() {
        let pki = TestPki::new();
        let s = Server::new(pki.server.identity(), pki.trust(), policy()).unwrap();
        let c = s.server_config();
        assert_eq!(c.send_tls13_tickets, 0);
        assert_eq!(c.max_early_data_size, 0);
        assert!(!c.session_storage.can_cache());
        assert_eq!(c.alpn_protocols, policy().alpn);
        assert_eq!(s.policy().alpn, policy().alpn);
    }

    #[test]
    fn client_config_disables_resumption_and_early_data() {
        let pki = TestPki::new();
        let c = Client::new(pki.client.identity(), pki.trust(), policy()).unwrap();
        let c = c.client_config();
        assert!(!c.enable_early_data);
        assert_eq!(c.alpn_protocols, policy().alpn);
    }

    #[test]
    fn debug_output_has_no_key_bytes() {
        let pki = TestPki::new();
        let id = pki.server.identity();
        let s = Server::new(pki.server.identity(), pki.trust(), policy()).unwrap();
        let c = Client::new(pki.server.identity(), pki.trust(), policy()).unwrap();
        assert_eq!(format!("{id:?}"), "Identity { chain_len: 1, .. }");
        for d in [format!("{s:?}"), format!("{c:?}")] {
            assert!(!d.contains("config") && !d.contains("key"));
        }
        let t = pki.trust();
        assert_eq!(format!("{t:?}"), "Trust { roots: 1, crls: 0 }");
        let dbg = format!("{id:?}{s:?}{c:?}");
        assert!(dbg.contains("Identity") && dbg.contains("Server") && dbg.contains("Client"));
        let body: String = pki
            .server
            .key
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert!(body.len() > 16);
        for w in body.as_bytes().windows(16) {
            assert!(!dbg.contains(std::str::from_utf8(w).unwrap()));
        }
    }

    #[test]
    #[cfg(unix)]
    fn insecure_key_mode_detected() {
        assert!(insecure_key_mode(0o644));
        assert!(!insecure_key_mode(0o600));
        assert!(!insecure_key_mode(0o400));
    }

    #[test]
    fn identity_rejects_pem_without_key() {
        let pki = TestPki::new();
        assert!(matches!(
            Identity::from_pem(pki.server.cert.as_bytes(), b""),
            Err(Error::Pem(_))
        ));
    }

    #[test]
    fn trust_rejects_empty_bundle() {
        assert!(matches!(Trust::from_pem(b""), Err(Error::Pem(_))));
    }
}
