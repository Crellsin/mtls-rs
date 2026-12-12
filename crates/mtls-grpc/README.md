# mtls-grpc

tonic 0.14 adapter: serve and call gRPC over connections verified by `mtls-core`.

`incoming` feeds tonic's `serve_with_incoming` from the core bounded accept loop, so every
connection tonic sees already passed the socket-IP allow-list (before any TLS byte), the
TLS 1.3 handshake with chain and CRL verification, and the SPKI pin check. Each request carries
that connection's `PeerInfo` in its extensions. `connect` builds a tonic `Channel` whose
connections are dialed by `Client::connect`. `MtlsInterceptor` re-checks a policy per
request (defense in depth): a request without `PeerInfo` is `Unauthenticated`, an IP or pin
failure is `PermissionDenied`. tonic's own TLS features are not used.

gRPC requires HTTP/2 negotiated by ALPN (grpc-go, for one, refuses without it): set
`alpn: vec![ALPN_H2.to_vec()]` on both the `Server` and the `Client` policy.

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

`host` in `connect` is a bare DNS name or IP literal (no brackets).
`Server::builder().add_service` needs tonic's `router` feature (on by default).
A complete example is in `examples/grpc.rs`.
