//! Real `HttpServer` over loopback: identity and IP come from the TLS session and socket only.

use actix_web::{test::TestRequest, web, App, FromRequest, HttpServer};
use mtls_actix::{on_connect, rustls_config, ClientCert, MtlsGuard};
use mtls_core::{
    rustls::{
        self,
        pki_types::{pem::PemObject, CertificateDer},
        AlertDescription,
    },
    test_util::{Pem, TestPki},
    Client, PeerInfo, Policy, Server,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Start the app (guard + `ClientCert` route) on `127.0.0.1:0`, over TLS when `server` is given.
fn start(policy: Policy, server: Option<&Server>) -> u16 {
    let http = HttpServer::new(move || {
        App::new().wrap(MtlsGuard::new(policy.clone())).route(
            "/",
            web::get().to(|c: ClientCert| async move { c.0.subject }),
        )
    })
    .workers(1)
    .disable_signals()
    .on_connect(on_connect);
    let http = match server {
        Some(s) => http.bind_rustls_0_23("127.0.0.1:0", rustls_config(s)),
        None => http.bind("127.0.0.1:0"),
    }
    .unwrap();
    let port = http.addrs()[0].port();
    actix_web::rt::spawn(http.run());
    port
}

/// Start a TLS server with `policy`; return a client presenting `id` and the port.
fn start_tls(pki: &TestPki, id: &Pem, policy: Policy) -> (Client, u16) {
    let server = Server::new(pki.server.identity(), pki.trust(), policy).unwrap();
    let port = start(server.policy().clone(), Some(&server));
    let client = Client::new(id.identity(), pki.trust(), Policy::default()).unwrap();
    (client, port)
}

fn request(path: &str, headers: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\r\n")
}

/// One mTLS request; `Err` when the handshake or the read fails.
async fn get(client: &Client, port: u16, headers: &str) -> std::io::Result<String> {
    let (_, mut s) = client
        .connect("127.0.0.1", port)
        .await
        .map_err(std::io::Error::other)?;
    s.write_all(request("/", headers).as_bytes()).await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn spki(cert_pem: &str) -> [u8; 32] {
    PeerInfo::spki_of(&CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()).unwrap()
}

fn networks(nets: &[&str]) -> Option<Vec<mtls_core::IpNetwork>> {
    Some(nets.iter().map(|n| n.parse().unwrap()).collect())
}

#[actix_web::test]
async fn authenticated_200() {
    let pki = TestPki::new();
    let policy = Policy {
        allowed_networks: networks(&["127.0.0.0/8"]),
        spki_pins: Some(vec![spki(&pki.client.cert)]),
        ..Policy::default()
    };
    let (client, port) = start_tls(&pki, &pki.client, policy);
    let resp = get(&client, port, "").await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("test-client"), "{resp}");
}

#[actix_web::test]
async fn xff_spoof_does_not_bypass() {
    let pki = TestPki::new();
    let policy = Policy {
        allowed_networks: networks(&["10.0.0.0/8"]),
        ..Policy::default()
    };
    let (client, port) = start_tls(&pki, &pki.client, policy);
    let spoof = "X-Forwarded-For: 10.1.1.1\r\nForwarded: for=10.1.1.1\r\nX-Real-IP: 10.1.1.1\r\n";
    let resp = get(&client, port, spoof).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(
        !resp.contains("10.1.1.1") && !resp.contains("127.0.0.1"),
        "{resp}"
    );
}

#[actix_web::test]
async fn pin_mismatch_is_403() {
    let pki = TestPki::new();
    let policy = Policy {
        spki_pins: Some(vec![spki(&pki.other_ca_client.cert)]),
        ..Policy::default()
    };
    let (client, port) = start_tls(&pki, &pki.client, policy);
    let resp = get(&client, port, "").await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
}

#[actix_web::test]
async fn h2_only_client_refused_and_worker_survives() {
    let pki = TestPki::new();
    let h2 = || Policy {
        alpn: vec![b"h2".to_vec()],
        ..Policy::default()
    };
    // The Server's own `Policy::alpn` must be ignored on this path too.
    let (client, port) = start_tls(&pki, &pki.client, h2());
    let h2_client = Client::new(pki.client.identity(), pki.trust(), h2()).unwrap();
    let err = h2_client.connect("127.0.0.1", port).await.unwrap_err();
    assert!(
        matches!(
            err,
            mtls_core::Error::Tls(rustls::Error::AlertReceived(
                AlertDescription::NoApplicationProtocol
            ))
        ),
        "{err:?}"
    );
    // Still serving. (actix-server restarts panicked workers, so the refusal above is the pin.)
    let resp = get(&client, port, "").await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
}

#[actix_web::test]
async fn wrong_ca_handshake_fails() {
    let pki = TestPki::new();
    let (client, port) = start_tls(&pki, &pki.other_ca_client, Policy::default());
    let err = get(&client, port, "").await.unwrap_err();
    let tls = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>());
    assert_eq!(
        tls,
        Some(&rustls::Error::AlertReceived(AlertDescription::UnknownCA)),
        "{err:?}"
    );
}

#[actix_web::test]
async fn plain_http_without_tls_is_403() {
    let port = start(Policy::default(), None);
    // `/unrouted` would be 404 past the guard, so its 403 is the guard's, not the extractor's.
    for path in ["/", "/unrouted"] {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(request(path, "").as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 403"), "{path}: {resp}");
    }
}

#[actix_web::test]
async fn client_cert_without_conn_data_is_403() {
    let req = TestRequest::default()
        .insert_header(("X-Client-Cert", "anything"))
        .to_http_request();
    let err = ClientCert::extract(&req).await.unwrap_err();
    assert_eq!(err.as_response_error().status_code(), 403);
}
