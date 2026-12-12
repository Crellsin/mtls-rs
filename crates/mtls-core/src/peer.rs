//! Verified-peer information handed to application code.

use crate::{Error, Result};
use rustls::pki_types::CertificateDer;
use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, SystemTime},
};
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, X509Certificate},
};

/// What an adapter knows about the authenticated peer after a verified handshake.
#[derive(Clone)]
pub struct PeerInfo {
    /// Socket address of the peer (never taken from proxy headers).
    pub remote_addr: SocketAddr,
    /// The peer's leaf certificate.
    pub cert: CertificateDer<'static>,
    /// SHA-256 over the certificate's SubjectPublicKeyInfo DER.
    pub spki_sha256: [u8; 32],
    /// Subject distinguished name.
    pub subject: String,
    /// Subject alternative names as `DNS:`, `IP:`, `URI:` or `email:` entries.
    pub sans: Vec<String>,
    /// End of the certificate validity period.
    pub not_after: SystemTime,
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>> {
    X509Certificate::from_der(der)
        .map(|(_, c)| c)
        .map_err(|_| Error::Certificate("malformed X.509 certificate".into()))
}

impl PeerInfo {
    /// SHA-256 of the certificate's SubjectPublicKeyInfo DER; the one hash all pin checks use.
    pub fn spki_of(der: &[u8]) -> Result<[u8; 32]> {
        let cert = parse(der)?;
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.public_key().raw);
        d.as_ref()
            .try_into()
            .map_err(|_| Error::Certificate("unexpected digest length".into()))
    }

    /// Build from a DER certificate.
    ///
    /// Performs no chain or signature verification. Pass only a certificate that rustls (or your
    /// framework's TLS layer) has already verified for this connection, and a `remote_addr` taken
    /// from the socket; never bytes or addresses from a request header.
    pub fn from_der(remote_addr: SocketAddr, cert: CertificateDer<'static>) -> Result<Self> {
        let x = parse(&cert)?;
        let secs = x.validity().not_after.timestamp();
        let not_after = u64::try_from(secs)
            .map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s))
            .map_err(|_| Error::Certificate("notAfter is before 1970".into()))?;
        let sans = match x.subject_alternative_name() {
            Ok(Some(ext)) => ext
                .value
                .general_names
                .iter()
                .filter_map(render_san)
                .collect(),
            Ok(None) => Vec::new(),
            Err(_) => return Err(Error::Certificate("malformed subjectAltName".into())),
        };
        let subject = x.subject().to_string();
        let spki_sha256 = Self::spki_of(&cert)?;
        Ok(Self {
            remote_addr,
            cert,
            spki_sha256,
            subject,
            sans,
            not_after,
        })
    }

    /// Build from the first peer certificate of a finished handshake.
    ///
    /// `remote_addr` must be taken from the socket, never from a request header.
    pub fn from_connection(remote_addr: SocketAddr, conn: &rustls::CommonState) -> Result<Self> {
        let first = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(Error::NoPeerCertificate)?;
        Self::from_der(remote_addr, first.clone().into_owned())
    }
}

fn render_san(n: &GeneralName<'_>) -> Option<String> {
    Some(match n {
        GeneralName::DNSName(d) => format!("DNS:{d}"),
        GeneralName::URI(u) => format!("URI:{u}"),
        GeneralName::RFC822Name(e) => format!("email:{e}"),
        GeneralName::IPAddress(b) => match b.len() {
            4 => format!("IP:{}", Ipv4Addr::from(<[u8; 4]>::try_from(*b).ok()?)),
            16 => format!("IP:{}", Ipv6Addr::from(<[u8; 16]>::try_from(*b).ok()?)),
            _ => return None,
        },
        _ => return None,
    })
}

impl fmt::Debug for PeerInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self
            .spki_sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        f.debug_struct("PeerInfo")
            .field("remote_addr", &self.remote_addr)
            .field("subject", &self.subject)
            .field("sans", &self.sans)
            .field("spki_sha256", &hex)
            .field("not_after", &self.not_after)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestPki;
    use rustls::pki_types::{pem::PemObject, CertificateDer};

    fn client_der() -> (TestPki, CertificateDer<'static>) {
        let pki = TestPki::new();
        let der = CertificateDer::from_pem_slice(pki.client.cert.as_bytes()).unwrap();
        (pki, der)
    }

    fn addr() -> SocketAddr {
        "127.0.0.1:4433".parse().unwrap()
    }

    #[test]
    fn peer_info_extracts_san_and_spki() {
        let (_pki, der) = client_der();
        let p = PeerInfo::from_der(addr(), der.clone()).unwrap();
        assert!(p.subject.contains("test-client"), "{}", p.subject);
        assert_eq!(p.sans, vec!["DNS:client.test".to_string()]);
        assert_eq!(p.spki_sha256, PeerInfo::spki_of(&der).unwrap());
        assert!(p.not_after > SystemTime::now());
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("cert:"), "{dbg}");
        let hex: String = p.spki_sha256.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), 64);
        assert!(dbg.contains(&hex), "{dbg}");
    }

    #[test]
    fn spki_matches_key_pair() {
        let (pki, der) = client_der();
        let kp = rcgen::KeyPair::from_pem(&pki.client.key).unwrap();
        let want = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            &rcgen::PublicKeyData::subject_public_key_info(&kp),
        );
        assert_eq!(PeerInfo::spki_of(&der).unwrap().as_slice(), want.as_ref());
    }

    #[test]
    fn garbage_der_is_certificate_error() {
        let der = CertificateDer::from(vec![1u8, 2, 3]);
        assert!(matches!(
            PeerInfo::from_der(addr(), der.clone()),
            Err(Error::Certificate(_))
        ));
        assert!(matches!(
            PeerInfo::spki_of(&der),
            Err(Error::Certificate(_))
        ));
    }
}
