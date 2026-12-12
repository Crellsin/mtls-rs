//! tonic server and channel over the mtls-core accept loop and connector.

use mtls_core::{
    rustls::pki_types::{pem::PemObject, CertificateDer},
    test_util::TestPki,
    Client, PeerInfo, Policy, Server,
};
use mtls_grpc::{connect, incoming, MtlsInterceptor, ALPN_H2};
use std::sync::Arc;
use tokio::net::TcpListener;
use tonic::{
    service::{interceptor::InterceptedService, Interceptor},
    Code, Request, Status,
};
use tonic_health::pb::{
    health_check_response::ServingStatus, health_client::HealthClient, HealthCheckRequest,
};

fn h2() -> Policy {
    Policy {
        alpn: vec![ALPN_H2.to_vec()],
        ..Policy::default()
    }
}

/// Serve tonic-health on `addr` over `incoming`, behind an interceptor enforcing `policy`;
/// returns the port.
async fn serve(pki: &TestPki, addr: &str, policy: Policy) -> u16 {
    let server = Arc::new(Server::new(pki.server.identity(), pki.trust(), h2()).unwrap());
    let listener = TcpListener::bind(addr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_, health) = tonic_health::server::health_reporter();
    let svc = InterceptedService::new(health, MtlsInterceptor::new(policy));
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming(listener, server)),
    );
    port
}

/// The TestPki client as the server would see it from 127.0.0.1.
fn client_peer(pki: &TestPki) -> PeerInfo {
    let der = CertificateDer::from_pem_slice(pki.client.cert.as_bytes()).unwrap();
    PeerInfo::from_der("127.0.0.1:4000".parse().unwrap(), der).unwrap()
}

fn intercept(policy: Policy, peer: Option<PeerInfo>) -> Result<Request<()>, Status> {
    let mut req = Request::new(());
    if let Some(peer) = peer {
        req.extensions_mut().insert(peer);
    }
    MtlsInterceptor::new(policy).call(req)
}

#[tokio::test]
async fn health_ok() {
    let pki = TestPki::new();
    // Pinned to this client and loopback: passes only if PeerInfo reached the interceptor.
    let strict = Policy {
        allowed_networks: Some(vec!["127.0.0.1/32".parse().unwrap()]),
        spki_pins: Some(vec![client_peer(&pki).spki_sha256]),
        ..Policy::default()
    };
    let port = serve(&pki, "127.0.0.1:0", strict).await;
    let client = Client::new(pki.client.identity(), pki.trust(), h2()).unwrap();
    let channel = connect(Arc::new(client), "127.0.0.1".into(), port)
        .await
        .unwrap();
    let resp = HealthClient::new(channel)
        .check(HealthCheckRequest::default())
        .await
        .unwrap();
    assert_eq!(resp.into_inner().status(), ServingStatus::Serving);
}

#[tokio::test]
async fn wrong_ca_fails() {
    let pki = TestPki::new();
    let port = serve(&pki, "127.0.0.1:0", Policy::default()).await;
    let client = Client::new(pki.other_ca_client.identity(), pki.trust(), h2()).unwrap();
    // Under TLS 1.3 the client can finish its handshake before the server rejects its
    // certificate, so the rejection surfaces either at connect or at the first call.
    let rejected = match connect(Arc::new(client), "127.0.0.1".into(), port).await {
        Err(_) => true,
        Ok(channel) => HealthClient::new(channel)
            .check(HealthCheckRequest::default())
            .await
            .is_err(),
    };
    assert!(rejected, "client from an untrusted CA was served");
}

#[tokio::test]
async fn ipv6_literal_host() {
    if TcpListener::bind("[::1]:0").await.is_err() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    let pki = TestPki::new();
    let port = serve(&pki, "[::1]:0", Policy::default()).await;
    let client = Client::new(pki.client.identity(), pki.trust(), h2()).unwrap();
    let channel = connect(Arc::new(client), "::1".into(), port).await.unwrap();
    HealthClient::new(channel)
        .check(HealthCheckRequest::default())
        .await
        .unwrap();
}

#[test]
fn interceptor_rejects_without_certs() {
    let err = intercept(Policy::default(), None).unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
}

#[test]
fn interceptor_denies_pin_mismatch() {
    let policy = Policy {
        spki_pins: Some(vec![[0; 32]]),
        ..Policy::default()
    };
    let err = intercept(policy, Some(client_peer(&TestPki::new()))).unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
}

#[test]
fn interceptor_denies_ip_outside_allowlist() {
    let policy = Policy {
        allowed_networks: Some(vec!["10.0.0.0/8".parse().unwrap()]),
        ..Policy::default()
    };
    let err = intercept(policy, Some(client_peer(&TestPki::new()))).unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
}
