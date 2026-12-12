//! Run-time test PKI generator. Everything is created in memory; nothing is committed.

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevokedCertParams, SanType, SerialNumber,
};
use time::{Duration, OffsetDateTime};

/// A PEM certificate (possibly a chain, leaf first) and its PKCS#8 private key.
#[derive(Clone)]
pub struct Pem {
    /// Certificate PEM; may contain a chain.
    pub cert: String,
    /// PKCS#8 private key PEM.
    pub key: String,
}

/// A set of generated identities covering the cases the security tests need.
pub struct TestPki {
    /// Trusted root CA certificate.
    pub ca: String,
    /// An unrelated root CA certificate.
    pub other_ca: String,
    /// Fresh CRL (signed by `ca`) listing `revoked_client`.
    pub crl: String,
    /// Stale CRL (signed by `ca`, `next_update` in the past) listing nothing.
    pub stale_crl: String,
    /// Fresh empty CRL signed by `other_ca`.
    pub other_ca_crl: String,
    /// Server identity for `localhost`, `127.0.0.1`, `::1`.
    pub server: Pem,
    /// Valid client identity.
    pub client: Pem,
    /// Client whose validity ended in 2020.
    pub expired_client: Pem,
    /// Client listed in `crl`.
    pub revoked_client: Pem,
    /// Client issued by `other_ca`.
    pub other_ca_client: Pem,
    /// Client issued by an intermediate of `ca`; `cert` holds leaf + intermediate.
    pub intermediate_client: Pem,
}

fn serial() -> SerialNumber {
    let mut b = [0u8; 16];
    aws_lc_rs::rand::fill(&mut b).expect("rng");
    b[0] &= 0x7f; // keep it a positive INTEGER
    b[0] |= 0x01;
    SerialNumber::from_slice(&b)
}

fn ca_params(cn: &str, ca: IsCa) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = ca;
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.serial_number = Some(serial());
    p
}

fn leaf_params(cn: &str, san: SanType, eku: ExtendedKeyUsagePurpose) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.subject_alt_names = vec![san];
    p.extended_key_usages = vec![eku];
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.serial_number = Some(serial());
    p
}

fn client_params() -> CertificateParams {
    leaf_params(
        "test-client",
        SanType::DnsName("client.test".try_into().unwrap()),
        ExtendedKeyUsagePurpose::ClientAuth,
    )
}

/// Sign `p` with `issuer`; returns the leaf cert PEM and key PEM.
fn issue(p: CertificateParams, issuer: &Issuer<'_, KeyPair>) -> Pem {
    let key = KeyPair::generate().unwrap();
    let cert = p.signed_by(&key, issuer).unwrap().pem();
    Pem {
        cert,
        key: key.serialize_pem(),
    }
}

fn crl(
    issuer: &Issuer<'_, KeyPair>,
    this: Duration,
    next: Duration,
    revoked: Vec<RevokedCertParams>,
) -> String {
    let now = OffsetDateTime::now_utc();
    CertificateRevocationListParams {
        this_update: now + this,
        next_update: now + next,
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked,
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .unwrap()
    .pem()
    .unwrap()
}

impl Pem {
    /// Parse into an [`Identity`](crate::Identity).
    pub fn identity(&self) -> crate::Identity {
        crate::Identity::from_pem(self.cert.as_bytes(), self.key.as_bytes()).unwrap()
    }
}

impl Default for TestPki {
    fn default() -> Self {
        Self::new()
    }
}

impl TestPki {
    /// Trust anchored at `ca` (no CRLs).
    pub fn trust(&self) -> crate::Trust {
        crate::Trust::from_pem(self.ca.as_bytes()).unwrap()
    }

    /// Generate a fresh PKI. Panics on failure (test-only).
    pub fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let ca_p = ca_params("test-ca", IsCa::Ca(BasicConstraints::Unconstrained));
        let ca = ca_p.clone().self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_p, ca_key);

        let other_key = KeyPair::generate().unwrap();
        let other_p = ca_params("other-ca", IsCa::Ca(BasicConstraints::Unconstrained));
        let other_ca = other_p.clone().self_signed(&other_key).unwrap();
        let other_issuer = Issuer::new(other_p, other_key);

        let int_key = KeyPair::generate().unwrap();
        let int_p = ca_params(
            "test-intermediate",
            IsCa::Ca(BasicConstraints::Constrained(0)),
        );
        let int_cert = int_p.clone().signed_by(&int_key, &ca_issuer).unwrap();
        let int_issuer = Issuer::new(int_p, int_key);

        let server = issue(
            {
                let mut p = leaf_params(
                    "localhost",
                    SanType::DnsName("localhost".try_into().unwrap()),
                    ExtendedKeyUsagePurpose::ServerAuth,
                );
                p.subject_alt_names
                    .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
                p.subject_alt_names
                    .push(SanType::IpAddress("::1".parse().unwrap()));
                p
            },
            &ca_issuer,
        );
        let client = issue(client_params(), &ca_issuer);
        let expired_client = issue(
            {
                let mut p = client_params();
                p.not_before = date_time_ymd(2020, 1, 1);
                p.not_after = date_time_ymd(2020, 12, 31);
                p
            },
            &ca_issuer,
        );
        let revoked_params = client_params();
        let revoked = RevokedCertParams {
            serial_number: revoked_params.serial_number.clone().unwrap(),
            revocation_time: OffsetDateTime::now_utc() - Duration::minutes(30),
            reason_code: None,
            invalidity_date: None,
        };
        let revoked_client = issue(revoked_params, &ca_issuer);
        let other_ca_client = issue(client_params(), &other_issuer);
        let mut intermediate_client = issue(client_params(), &int_issuer);
        intermediate_client.cert.push_str(&int_cert.pem());

        Self {
            ca: ca.pem(),
            other_ca: other_ca.pem(),
            crl: crl(
                &ca_issuer,
                -Duration::hours(1),
                Duration::days(1),
                vec![revoked],
            ),
            other_ca_crl: crl(
                &other_issuer,
                -Duration::hours(1),
                Duration::days(1),
                vec![],
            ),
            stale_crl: crl(&ca_issuer, -Duration::days(2), -Duration::days(1), vec![]),
            server,
            client,
            expired_client,
            revoked_client,
            other_ca_client,
            intermediate_client,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::*;

    fn leaf(pem: &str) -> Vec<u8> {
        x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .contents
    }

    #[test]
    fn pki_generates_distinct_keys() {
        let pki = TestPki::new();
        let all = [
            &pki.server,
            &pki.client,
            &pki.expired_client,
            &pki.revoked_client,
            &pki.other_ca_client,
            &pki.intermediate_client,
        ];
        let ders: Vec<Vec<u8>> = all.iter().map(|p| leaf(&p.cert)).collect();
        let certs: Vec<X509Certificate> = ders
            .iter()
            .map(|d| X509Certificate::from_der(d).unwrap().1)
            .collect();
        let [server, client, expired, ..] = &certs[..] else {
            panic!("expected six certs")
        };
        for i in 0..certs.len() {
            for j in i + 1..certs.len() {
                assert_ne!(
                    certs[i].public_key().raw,
                    certs[j].public_key().raw,
                    "{i} == {j}"
                );
            }
        }
        let sans = server.subject_alternative_name().unwrap().unwrap();
        let names = &sans.value.general_names;
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        assert!(names.contains(&GeneralName::DNSName("localhost")));
        assert!(names.contains(&GeneralName::IPAddress(&[127, 0, 0, 1])));
        assert!(names.contains(&GeneralName::IPAddress(&v6)));
        assert!(
            client
                .extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .client_auth
        );
        assert!(expired.validity().not_after < ASN1Time::now());
        assert_eq!(
            pki.intermediate_client
                .cert
                .matches("BEGIN CERTIFICATE")
                .count(),
            2
        );
        assert!(pki.crl.contains("BEGIN X509 CRL") && pki.stale_crl.contains("BEGIN X509 CRL"));
    }
}
