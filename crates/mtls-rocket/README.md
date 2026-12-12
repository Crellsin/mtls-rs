# mtls-rocket

Rocket adapter: a fail-closed request guard over Rocket's own mutual TLS.

Rocket 0.5 terminates TLS itself (rustls 0.23 on the `ring` provider as of 0.5.4) and
verifies the client chain against `tls.mutual.ca_certs`. This crate cannot reach that
handshake or its configuration; `MtlsPeer` adds the `Policy` IP allow-list and SPKI pins
after it, from the certificate Rocket verified and the socket address.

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

## Limits on this path

Rocket builds its own TLS server config, so unlike the other mtls-rs adapters:

- **No revocation checking.** Rocket exposes no CRL configuration, so revoked client
  certificates are accepted; `Trust::with_crl_pem` and friends do not apply here.
- **Session resumption is on.** Rocket's listener keeps a 1024-entry session cache and issues
  session tickets; a resumed session reuses the client certificate verified at the original
  handshake without verifying it again.
- **No post-quantum key exchange.** The `ring` provider offers only X25519, P-256 and P-384,
  not the hybrid X25519MLKEM768 the aws-lc-rs adapters negotiate.
- **TLS 1.2 is on by default.** Set `tls.ciphers` to `CipherSuite::TLS_V13_SET` for TLS 1.3
  only.

Also:

- Set `tls.mutual.mandatory = true` in the Rocket config so clients without a certificate
  are refused at the handshake.
- IP decisions use the socket address (`Request::remote`) only. `X-Real-IP` and Rocket's
  `client_ip()` are never read; behind a reverse proxy the checked address is the proxy's.
  Do not call `Request::set_remote` in a fairing: the guard trusts `remote()`.
- Only routes that take `MtlsPeer` are protected. A route without the guard is
  unauthenticated, even when `tls.mutual.mandatory` is set: Rocket checks the chain, not the
  `Policy`.
- The guard runs per request, so a peer from a denied IP completes the TLS handshake first.
  `Policy::handshake_timeout`, `Policy::max_pending_handshakes` and `Policy::alpn` do not
  apply; Rocket owns the listener.

## Guard outcomes

No managed `Policy`: 500. No remote address: 403. IP denied: 403. No or invalid client
certificate: 401 (the request is never forwarded to the handler). Pin mismatch: 403.

A complete server is in `examples/rocket.rs`.
