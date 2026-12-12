# mtls-rs

Mutual TLS for Rust servers and clients, with an IP allow-list and optional certificate pins.
TLS 1.3 only, aws-lc-rs crypto, client certificates required. Adapters for raw TCP, actix-web,
Rocket and gRPC (tonic).

Rust 1.89 or newer. License: GPL-3.0-only. Upgrading from 0.1.0: see
[Migrating from 0.1.0](#migrating-from-010) and [CHANGELOG.md](CHANGELOG.md); 0.1.0 had
security defects and must not be used.

## What it verifies

- The peer certificate chain, against your CA roots (rustls and webpki do the checking).
- Revocation, only if you supply CRLs: every issuer in the peer's chain needs a CRL or the chain
  is denied; expired CRLs are refused. Without CRLs there is no revocation checking.
- The peer's socket IP against `Policy::allowed_networks`. The IP is never read from a header.
- Optional SHA-256 pins of the peer certificate's SubjectPublicKeyInfo.

mTLS must terminate in the process that uses this library. Behind a TLS-terminating proxy the
library sees the proxy, not the client. See [SECURITY.md](SECURITY.md) for the threat model.

## Crates

| Crate | Purpose |
|---|---|
| `mtls-core` | `Identity`, `Trust`, `Policy`, `Server`, `Client`, `PeerInfo` |
| `mtls-tcp` | `TcpServer` over the core accept loop |
| `mtls-actix` | `on_connect` + `MtlsGuard` middleware + `ClientCert` extractor |
| `mtls-rocket` | `MtlsPeer` request guard (Rocket terminates TLS; see limits) |
| `mtls-grpc` | tonic 0.14 `incoming`, `connect` and `MtlsInterceptor` |

## Defaults

| Setting | Default |
|---|---|
| TLS versions | 1.3 only |
| Key exchange | X25519MLKEM768 preferred (aws-lc-rs adapters) |
| Session resumption, tickets, 0-RTT | off |
| Client certificate | required |
| CRLs | none; with CRLs, unknown status denied and stale CRL refused |
| IP allow-list | `None` = no filtering; `Some(empty)` = deny all |
| Handshake timeout | 10 s |
| Concurrent handshakes | 256 (accept loop only; it may also buffer up to 256 verified streams) |

mtls-actix and mtls-rocket differ on some rows because the framework owns the handshake; see
their sections and SECURITY.md.

## mtls-core

```no_run
use mtls_core::{Client, Identity, Policy, Server, Trust};
use std::sync::Arc;

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let trust = Trust::from_pem_file("ca.pem")?;

    // Server: accept one verified connection.
    let identity = Identity::from_pem_files("server.pem", "server.key")?;
    let server = Arc::new(Server::new(identity, trust.clone(), Policy::default())?);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8443").await?;
    let mut verified = server.spawn_accept_loop(listener);
    if let Some((peer, _stream)) = verified.recv().await {
        println!("client {}", peer.subject);
    }

    // Client.
    let identity = Identity::from_pem_files("client.pem", "client.key")?;
    let client = Client::new(identity, trust, Policy::default())?;
    let (peer, _stream) = client.connect("server.example", 8443).await?;
    println!("server {}", peer.subject);
    Ok(())
}
```

## mtls-tcp

```no_run
use mtls_core::{Client, Identity, Policy, Server, Trust};
use mtls_tcp::TcpServer;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_pem_files("server.pem", "server.key")?;
    let trust = Trust::from_pem_file("client-ca.pem")?;
    let server = Arc::new(Server::new(identity, trust, Policy::default())?);
    let mut tcp = TcpServer::bind("0.0.0.0:8443", server).await?;
    while let Some((peer, mut stream)) = tcp.accept().await {
        println!("connection from {}", peer.subject);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
    }
    Ok(())
}

async fn call() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_pem_files("client.pem", "client.key")?;
    let trust = Trust::from_pem_file("server-ca.pem")?;
    let client = Client::new(identity, trust, Policy::default())?;
    let (_peer, mut stream) = client.connect("server.example", 8443).await?;
    stream.write_all(b"hello").await?;
    Ok(())
}
```

## mtls-actix

actix owns the handshake, so the IP and pin checks run per request after it (a denied peer gets
403 after completing TLS), and `Policy::handshake_timeout`, `max_pending_handshakes` and `alpn`
do not apply. Headers such as `X-Forwarded-For` and `X-Client-Cert` are never read.

```no_run
use actix_web::{web, App, HttpServer};
use mtls_actix::{on_connect, rustls_config, ClientCert, MtlsGuard};
use mtls_core::{Identity, Policy, Server, Trust};

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_pem_files("server.pem", "server.key")?;
    let trust = Trust::from_pem_file("client-ca.pem")?;
    let server = Server::new(identity, trust, Policy::default())?;
    let policy = server.policy().clone();
    HttpServer::new(move || {
        App::new()
            .wrap(MtlsGuard::new(policy.clone()))
            .route("/", web::get().to(|c: ClientCert| async move { c.0.subject }))
    })
    .on_connect(on_connect) // before any bind
    .bind_rustls_0_23("0.0.0.0:8443", rustls_config(&server))?
    .run()
    .await?;
    Ok(())
}
```

## mtls-rocket

Rocket 0.5 terminates TLS itself, on the `ring` provider. On this path there is no CRL checking,
session resumption is on, there is no post-quantum key exchange, and TLS 1.2 is enabled unless
you set `tls.ciphers` to `CipherSuite::TLS_V13_SET`. Set `tls.mutual.mandatory = true`. Only
routes that take `MtlsPeer` are protected.

```no_run
use mtls_core::Policy;
use mtls_rocket::MtlsPeer;
use rocket::{get, routes, Build, Rocket};

#[get("/")]
fn whoami(peer: MtlsPeer<'_>) -> String {
    peer.cert.subject().to_string()
}

fn app(policy: Policy) -> Rocket<Build> {
    rocket::build().manage(policy).mount("/", routes![whoami])
}
```

## mtls-grpc

Set `alpn: vec![ALPN_H2.to_vec()]` on both the server and client policy. tonic's own TLS features
are not used.

```no_run
use mtls_core::{Client, Identity, Policy, Server, Trust};
use mtls_grpc::{connect, incoming, MtlsInterceptor, ALPN_H2};
use std::sync::Arc;
use tonic::service::interceptor::InterceptedService;

async fn run(
    server_id: Identity,
    client_id: Identity,
    trust: Trust,
) -> Result<(), Box<dyn std::error::Error>> {
    let h2 = || Policy { alpn: vec![ALPN_H2.to_vec()], ..Policy::default() };
    let server = Arc::new(Server::new(server_id, trust.clone(), h2())?);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:50051").await?;
    let (_, health) = tonic_health::server::health_reporter(); // any tonic service
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(InterceptedService::new(health, MtlsInterceptor::new(Policy::default())))
            .serve_with_incoming(incoming(listener, server)),
    );

    let client = Arc::new(Client::new(client_id, trust, h2())?);
    let channel = connect(client, "localhost".into(), 50051).await?;
    let _ = channel;
    Ok(())
}
```

## Private keys

Only `Identity` holds private-key bytes, kept in `Zeroizing`; its `Debug` output prints none.
Unix key files readable by group or others log a warning. In Kubernetes, mount key secrets with
`defaultMode: 0400`. Test certificates are generated at run time by
`mtls_core::test_util::TestPki` (feature `test-util`); no key files are committed.

## Migrating from 0.1.0

0.2.0 is a rewrite of the public API. There is no compatibility layer.

| 0.1.0 | 0.2.0 |
|---|---|
| `ConnectionValidator`, `CertificateManager`, `TlsConfig` | `Server`, `Client`, `Identity`, `Trust` |
| `IPWhitelistValidator`, per-family lists | `Policy::allowed_networks` (one list; `Some(empty)` denies all) |
| YAML/TOML-style config structs | None; build `Policy` in code |
| TLS 1.2 minimum, cipher settings | TLS 1.3 only, no knobs |
| actix middleware, `X-Client-Cert`, `X-Forwarded-For` | `on_connect` + `MtlsGuard` + `ClientCert`, socket address only |
| Rocket fairing | `MtlsPeer` request guard + `rocket.manage(policy)` |
| gRPC stub | `incoming`, `connect`, `MtlsInterceptor` |

Also: the minimum Rust version is 1.89, the license is SPDX `GPL-3.0-only`, and the 0.1.0 test CA
key (`tests/certs/ca/ca.key`, in git history) is public: never trust that CA. Regenerate your
certificates if you ever used it.

## Reporting vulnerabilities

devsecurity@ewasila.com. See [SECURITY.md](SECURITY.md).
