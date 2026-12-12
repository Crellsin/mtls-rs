# mtls-core

Mutual TLS for Rust servers and clients: TLS 1.3 only, aws-lc-rs crypto provider, client
certificates required, an optional IP allow-list and optional SPKI pins. The adapter crates
(`mtls-tcp`, `mtls-actix`, `mtls-rocket`, `mtls-grpc`) build on it.

## What it verifies

- The peer certificate chain, against the CA roots in `Trust` (rustls and webpki; this crate
  does no chain checking of its own).
- Revocation, if you supply CRLs: every issuer in the peer's chain needs a CRL, otherwise the
  chain is denied. A CRL past its `nextUpdate` is refused. Without CRLs there is no revocation
  checking.
- The peer's socket IP against `Policy::allowed_networks`, before any TLS byte on the server and
  for every resolved address before dialing on the client.
- Optional SHA-256 pins of the peer certificate's SubjectPublicKeyInfo, after chain validation.

The IP comes from the socket, never from a header.

## Example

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

## Policy

`Policy::allowed_networks`: `None` means no filtering, `Some(vec![])` denies everyone (fail
closed). IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are matched as IPv4.
`Policy::spki_pins` holds pins; `mtls_core::parse_pin` reads 64 hex characters, optionally
separated by `:`. `Policy::handshake_timeout` defaults to 10 s and
`Policy::max_pending_handshakes` to 256 (0 panics; enforced by the accept loop only, which may
also buffer up to 256 verified streams).

## CRLs

`Trust::with_crl_pem` and `Trust::with_crl_file` take a PEM bundle with one CRL per issuer. Two
CRLs from the same issuer in one `Trust` are rejected with `Error::Pem`, because webpki
consults only the first. CRLs partitioned by issuing distribution point are therefore not
supported: merge them into one CRL per issuer. A CRL that x509-parser or webpki cannot parse
fails at load. Configs are built once, so to rotate a CRL build a new `Trust` and a new
`Server`/`Client`. When a loaded CRL passes its `nextUpdate`, every peer of that issuer is denied
until then.

## Private keys

Only `Identity` holds private-key bytes, in `Zeroizing`. `Identity::from_pem_files` wipes its
read buffer; `Identity::from_pem` does not wipe the buffer you pass in. On Unix a key file
readable by group or others logs a warning (it is not refused). `Debug` output of `Identity`,
`Server`, `Client` and `PeerInfo` contains no key or certificate bytes.

## Features

`test-util` exposes `mtls_core::test_util::TestPki`, which generates certificates at run time
for tests. Do not enable it in production builds.

See the workspace `SECURITY.md` for the threat model and defaults.
