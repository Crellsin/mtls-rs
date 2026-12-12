//! Core mTLS primitives (TLS 1.3, aws-lc-rs) with IP allow-listing and certificate pinning.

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
    pki_types::{pem::PemObject, CertificateDer, CertificateRevocationListDer, PrivateKeyDer},
    server::{NoServerSessionStorage, WebPkiClientVerifier},
    ClientConfig, RootCertStore, ServerConfig,
};
use std::{fmt, path::Path, sync::Arc};
use zeroize::Zeroizing;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn pem_err(e: impl fmt::Display) -> Error {
    Error::Pem(e.to_string())
}

/// A certificate chain (leaf first) and its private key. The key is zeroized on drop.
pub struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<PrivateKeyDer<'static>>,
}

impl Identity {
    /// Parse a PEM certificate chain and a PEM private key.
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
#[derive(Debug, Clone)]
pub struct Trust {
    roots: Arc<RootCertStore>,
    crls: Vec<CertificateRevocationListDer<'static>>,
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

    /// Add a PEM CRL.
    pub fn with_crl_pem(mut self, crl_pem: &[u8]) -> Result<Self> {
        self.crls
            .push(CertificateRevocationListDer::from_pem_slice(crl_pem).map_err(pem_err)?);
        Ok(self)
    }

    /// Read a CA bundle from a file.
    pub fn from_pem_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_pem(&std::fs::read(path)?)
    }

    /// Read a CRL from a file.
    pub fn with_crl_file(self, path: impl AsRef<Path>) -> Result<Self> {
        self.with_crl_pem(&std::fs::read(path)?)
    }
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
    fn server_config_is_hardened() {
        let pki = TestPki::new();
        let s = Server::new(pki.server.identity(), pki.trust(), policy()).unwrap();
        let c = s.server_config();
        assert_eq!(c.send_tls13_tickets, 0);
        assert_eq!(c.max_early_data_size, 0);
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
