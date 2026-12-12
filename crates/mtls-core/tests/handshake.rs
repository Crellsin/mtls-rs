//! Handshake matrix: each test pins one security claim of `Server::accept` / `Client::connect`.

use mtls_core::{
    test_util::{Pem, TestPki},
    tokio_rustls::{client, server, TlsConnector},
    Client, Error, PeerInfo, Policy, Server, Trust,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    CertificateError,
    Error::InvalidCertificate,
    HandshakeKind, NamedGroup,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

type ServerSide = mtls_core::Result<(PeerInfo, server::TlsStream<TcpStream>)>;
type ClientSide = mtls_core::Result<(PeerInfo, client::TlsStream<TcpStream>)>;

/// Assert `$r` is an `Err` matching the pattern (guards allowed).
macro_rules! assert_err {
    ($r:expr, $($p:tt)+) => {
        match &$r {
            Err(e) => assert!(matches!(e, $($p)+), "unexpected error: {e:?}"),
            Ok(_) => panic!("expected an error, got Ok"),
        }
    };
}

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// CA plus its fresh CRL (lists `revoked_client`).
fn crl_trust(pki: &TestPki) -> Trust {
    pki.trust().with_crl_pem(pki.crl.as_bytes()).unwrap()
}

fn srv(pki: &TestPki, trust: Trust, policy: Policy) -> Server {
    Server::new(pki.server.identity(), trust, policy).unwrap()
}

/// Client presenting `id`, verifying the server against CA + CRL.
fn cli(pki: &TestPki, id: &Pem, policy: Policy) -> Client {
    Client::new(id.identity(), crl_trust(pki), policy).unwrap()
}

fn spki(cert_pem: &str) -> [u8; 32] {
    PeerInfo::spki_of(&CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()).unwrap()
}

fn only_10_8() -> Policy {
    Policy {
        allowed_networks: Some(vec!["10.0.0.0/8".parse().unwrap()]),
        ..Policy::default()
    }
}

/// Bind `127.0.0.1:0`; the server task runs `accept` on one connection.
async fn listen(server: Server) -> (u16, JoinHandle<ServerSide>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let task = tokio::spawn(async move { server.accept(l.accept().await.unwrap().0).await });
    (port, task)
}

/// One connection: the server `accept`s, the client `connect`s to `host`.
async fn run(server: Server, client: &Client, host: &str) -> (ServerSide, ClientSide) {
    let (port, task) = listen(server).await;
    let c = client.connect(host, port).await;
    (task.await.unwrap(), c)
}

/// Default policies; client `id` connects to 127.0.0.1; server verifies with `server_trust`.
async fn run_default(pki: &TestPki, id: &Pem, server_trust: Trust) -> (ServerSide, ClientSide) {
    let c = cli(pki, id, Policy::default());
    run(srv(pki, server_trust, Policy::default()), &c, "127.0.0.1").await
}

#[tokio::test]
async fn happy_path() {
    let pki = TestPki::new();
    let (s, c) = run_default(&pki, &pki.client, crl_trust(&pki)).await;
    let (sp, _) = s.unwrap();
    let (cp, _) = c.unwrap();
    assert!(sp.subject.contains("test-client"), "{}", sp.subject);
    assert_eq!(sp.remote_addr.ip(), LOCALHOST);
    assert!(
        cp.sans.iter().any(|s| s == "DNS:localhost"),
        "{:?}",
        cp.sans
    );
}

#[tokio::test]
async fn wrong_ca_rejected() {
    let pki = TestPki::new();
    let (s, _) = run_default(&pki, &pki.other_ca_client, crl_trust(&pki)).await;
    assert_err!(
        s,
        Error::Tls(InvalidCertificate(CertificateError::UnknownIssuer))
    );
}

#[tokio::test]
async fn expired_client_rejected() {
    let pki = TestPki::new();
    let (s, _) = run_default(&pki, &pki.expired_client, crl_trust(&pki)).await;
    assert_err!(
        s,
        Error::Tls(InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. }
        ))
    );
}

#[tokio::test]
async fn revoked_client_rejected() {
    let pki = TestPki::new();
    let (s, _) = run_default(&pki, &pki.revoked_client, crl_trust(&pki)).await;
    assert_err!(s, Error::Tls(InvalidCertificate(CertificateError::Revoked)));
}

#[tokio::test]
async fn stale_crl_rejects_client() {
    let pki = TestPki::new();
    let trust = pki.trust().with_crl_pem(pki.stale_crl.as_bytes()).unwrap();
    let (s, _) = run_default(&pki, &pki.client, trust).await;
    assert_err!(
        s,
        Error::Tls(InvalidCertificate(
            CertificateError::ExpiredRevocationList
                | CertificateError::ExpiredRevocationListContext { .. }
        ))
    );
}

#[tokio::test]
async fn intermediate_chain_ok() {
    let pki = TestPki::new();
    let (s, c) = run_default(&pki, &pki.intermediate_client, pki.trust()).await;
    let (sp, _) = s.unwrap();
    c.unwrap();
    assert_eq!(sp.spki_sha256, spki(&pki.intermediate_client.cert));
}

/// With CRLs configured, a chain whose intermediate has no CRL has unknown status: refused.
#[tokio::test]
async fn intermediate_without_issuer_crl_rejected() {
    let pki = TestPki::new();
    let (s, _) = run_default(&pki, &pki.intermediate_client, crl_trust(&pki)).await;
    assert_err!(
        s,
        Error::Tls(InvalidCertificate(
            CertificateError::UnknownRevocationStatus
        ))
    );
}

#[tokio::test]
async fn trust_bundle_accepts_both_cas() {
    let pki = TestPki::new();
    let bundle = format!("{}{}", pki.ca, pki.other_ca);
    for id in [&pki.client, &pki.other_ca_client] {
        let trust = Trust::from_pem(bundle.as_bytes()).unwrap();
        let (s, c) = run_default(&pki, id, trust).await;
        assert_eq!(s.unwrap().0.spki_sha256, spki(&id.cert));
        c.unwrap();
    }
}

#[tokio::test]
async fn ip_denied_before_handshake() {
    let pki = TestPki::new();
    let c = cli(&pki, &pki.client, Policy::default());
    let (s, c) = run(srv(&pki, crl_trust(&pki), only_10_8()), &c, "127.0.0.1").await;
    assert_err!(s, Error::IpDenied(ip) if *ip == LOCALHOST);
    // The server sent no TLS byte (no alert): the client sees a transport error.
    assert_err!(c, Error::Io(_));
}

#[tokio::test]
async fn connect_denied_ip_never_dials() {
    let pki = TestPki::new();
    // A port with no listener: dialing it would fail with a connection-refused `Io` error.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = cli(&pki, &pki.client, only_10_8());
    assert_err!(c.connect("127.0.0.1", port).await, Error::IpDenied(ip) if *ip == LOCALHOST);
}

#[tokio::test]
async fn pin_match_ok() {
    let pki = TestPki::new();
    let pin = spki(&pki.client.cert);
    let policy = Policy {
        spki_pins: Some(vec![pin]),
        ..Policy::default()
    };
    let c = cli(&pki, &pki.client, Policy::default());
    let (s, c) = run(srv(&pki, crl_trust(&pki), policy), &c, "127.0.0.1").await;
    assert_eq!(s.unwrap().0.spki_sha256, pin);
    c.unwrap();
}

#[tokio::test]
async fn pin_mismatch_rejected() {
    let pki = TestPki::new();
    let policy = Policy {
        spki_pins: Some(vec![spki(&pki.other_ca_client.cert)]),
        ..Policy::default()
    };
    let c = cli(&pki, &pki.client, Policy::default());
    let (s, _) = run(srv(&pki, crl_trust(&pki), policy), &c, "127.0.0.1").await;
    assert_err!(s, Error::PinMismatch);
}

#[tokio::test]
async fn client_pins_server() {
    let pki = TestPki::new();
    let pinned = |pem: &str| Policy {
        spki_pins: Some(vec![spki(pem)]),
        ..Policy::default()
    };
    let good = cli(&pki, &pki.client, pinned(&pki.server.cert));
    let (_, c) = run(
        srv(&pki, crl_trust(&pki), Policy::default()),
        &good,
        "127.0.0.1",
    )
    .await;
    assert_eq!(c.unwrap().0.spki_sha256, spki(&pki.server.cert));

    let bad = cli(&pki, &pki.client, pinned(&pki.client.cert));
    let (_, c) = run(
        srv(&pki, crl_trust(&pki), Policy::default()),
        &bad,
        "127.0.0.1",
    )
    .await;
    assert_err!(c, Error::PinMismatch);
}

#[tokio::test]
async fn hostname_connect_localhost() {
    let pki = TestPki::new();
    let c = cli(&pki, &pki.client, Policy::default());
    let (s, c) = run(
        srv(&pki, crl_trust(&pki), Policy::default()),
        &c,
        "localhost",
    )
    .await;
    s.unwrap();
    assert_eq!(c.unwrap().0.remote_addr.ip(), LOCALHOST);
}

#[tokio::test]
async fn silent_client_times_out() {
    let pki = TestPki::new();
    let policy = Policy {
        handshake_timeout: Duration::from_millis(300),
        ..Policy::default()
    };
    let (port, task) = listen(srv(&pki, crl_trust(&pki), policy)).await;
    let _silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("server still waiting after 2 s")
        .unwrap();
    assert_err!(r, Error::Timeout);
}

#[tokio::test]
async fn kx_is_x25519mlkem768() {
    let pki = TestPki::new();
    let (_, c) = run_default(&pki, &pki.client, crl_trust(&pki)).await;
    let (_, tls) = c.unwrap();
    let kx = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(kx.name(), NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn second_connection_is_full_handshake() {
    let pki = TestPki::new();
    let server = srv(&pki, crl_trust(&pki), Policy::default());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (s, _) = l.accept().await.unwrap();
            let (_, mut tls) = server.accept(s).await.unwrap();
            assert_eq!(tls.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
            tls.write_all(b"x").await.unwrap();
            tls.flush().await.unwrap();
        }
    });
    let c = cli(&pki, &pki.client, Policy::default());
    for _ in 0..2 {
        let (_, mut tls) = c.connect("127.0.0.1", port).await.unwrap();
        // Reading app data makes the client process any session ticket sent before it.
        tls.read_exact(&mut [0u8; 1]).await.unwrap();
        assert_eq!(tls.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
    }
    task.await.unwrap();
}

#[tokio::test]
async fn tls12_only_client_refused() {
    let pki = TestPki::new();
    let (port, task) = listen(srv(&pki, crl_trust(&pki), Policy::default())).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pki.ca.as_bytes()).unwrap())
        .unwrap();
    let chain = CertificateDer::pem_slice_iter(pki.client.cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(pki.client.key.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let c = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await;
    assert!(c.is_err(), "TLS 1.2 handshake completed");
    assert_err!(
        task.await.unwrap(),
        Error::Tls(rustls::Error::PeerIncompatible(_))
    );
}

#[tokio::test]
async fn crl_bundle_with_two_crls_loads_both() {
    let pki = TestPki::new();
    // One CRL per issuer: with only the first CRL loaded, `other_ca_client` would get
    // `UnknownRevocationStatus`.
    let bundle = format!("{}\n{}", pki.crl, pki.other_ca_crl);
    let roots = format!("{}\n{}", pki.ca, pki.other_ca);
    let trust = Trust::from_pem(roots.as_bytes())
        .unwrap()
        .with_crl_pem(bundle.as_bytes())
        .unwrap();
    let (s, _) = run_default(&pki, &pki.revoked_client, trust.clone()).await;
    assert_err!(s, Error::Tls(InvalidCertificate(CertificateError::Revoked)));
    let (s, _) = run_default(&pki, &pki.other_ca_client, trust).await;
    s.unwrap();
}

#[tokio::test]
async fn client_does_not_resume_against_ticketing_server() {
    let pki = TestPki::new();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pki.ca.as_bytes()).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let chain = CertificateDer::pem_slice_iter(pki.server.cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(pki.server.key.as_bytes()).unwrap();
    // Default ticketing: this server does send session tickets.
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = mtls_core::tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (s, _) = l.accept().await.unwrap();
            let mut tls = acceptor.accept(s).await.unwrap();
            tls.write_all(b"x").await.unwrap();
            tls.flush().await.unwrap();
        }
    });
    let c = cli(&pki, &pki.client, Policy::default());
    for _ in 0..2 {
        let (_, mut tls) = c.connect("127.0.0.1", port).await.unwrap();
        tls.read_exact(&mut [0u8; 1]).await.unwrap();
        assert_eq!(tls.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
    }
    task.await.unwrap();
}
