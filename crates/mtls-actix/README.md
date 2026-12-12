# mtls-actix

Actix-web adapter: identify the client from the TLS session, never from request headers.

actix owns the accept loop and the TLS handshake, so the only trustworthy facts about a
request are the peer certificate rustls verified during the handshake and the socket peer
address. `on_connect` captures both once per connection as a `PeerInfo`; `MtlsGuard` applies the
`Policy` IP allow-list and SPKI pins to it, and `ClientCert` hands it to handlers. Proxy headers
(`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Client-Cert`) are never read; behind a reverse
proxy the checked address is the proxy's.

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

## Limits on this path

- actix enforces its own TLS handshake timeout (3 s default,
  `HttpServer::tls_handshake_timeout`) and concurrent-handshake cap (256 default,
  `HttpServer::max_connection_rate`); `Policy::handshake_timeout` and
  `Policy::max_pending_handshakes` do not apply.
- ALPN is owned by actix (`http/1.1`, plus `h2` with actix-web's `http2` feature);
  `rustls_config` clears it and `Policy::alpn` is ignored. With actix-web's `http2` feature off,
  only HTTP/1.1 is served and an h2-only client is refused at the handshake.
- The IP allow-list is checked per request, so a peer from a denied IP still completes the TLS
  handshake before `MtlsGuard` answers 403.
- A listener bound without TLS, or without `on_connect`, has no `PeerInfo`: every request gets
  403.

The TLS settings (TLS 1.3 only, no resumption, no 0-RTT, CRLs) come from `mtls-core` through
`rustls_config`. A complete server is in `examples/actix.rs`.
