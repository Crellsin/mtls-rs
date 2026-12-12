# Changelog

## 0.2.0 - Unreleased

0.1.0 is unsupported and will be yanked. Do not use it.

### Security

Defects in 0.1.0, all fixed by the rewrite:

1. `CertificateValidation::validate_certificate_chain` compared issuer and subject names only
   and verified no signatures. It was not on the rustls handshake path, but it was public API
   documented as chain validation.
2. `validate_key_usage` tested the wrong bits.
3. The mtls-actix middleware took the client IP from `X-Forwarded-For` or `Forwarded`
   (via `realip_remote_addr()`), which bypassed the IP allow-list, fell back to 127.0.0.1, and
   never checked certificates.
4. The mtls-rocket fairing let requests reach the handler even when the IP check failed (a
   `local_cache` type mismatch meant the 403 never fired), took the IP from `X-Real-IP` or
   `X-Forwarded-For`, and left the certificate check as a TODO.
5. The IP allow-list allowed everything when a per-family list was empty, and an IPv4-only
   list allowed every IPv6 address, including IPv4-mapped ones (`::ffff:a.b.c.d`).
6. `TlsConfig` minimum and maximum version, cipher suites and `verify_server` were never
   applied.
7. There was no handshake timeout (`timeout_seconds` was ignored), and mtls-tcp ran handshakes
   inline in the accept loop, so one slow client blocked all others.
8. `CertificateManager` derived `Debug` over the raw private key bytes.
9. Vulnerable or unmaintained dependencies: rustls 0.22.4 (RUSTSEC-2026-0346,
   RUSTSEC-2026-0349), rustls-webpki 0.102.8 (RUSTSEC-2026-0098, -0099, -0104, -0049) and
   rustls-pemfile (RUSTSEC-2025-0134, unmaintained).
10. mtls-grpc was an empty stub. mtls-actix shipped an uncompiled extractor that trusted a
    client-supplied `X-Client-Cert` header; it was not in the build but was in the published
    source.
11. The test CA private key (`tests/certs/ca/ca.key`) was committed and remains in git history.
    It is public; never trust that CA.

### Breaking

- API reset. `ConnectionValidator`, `CertificateManager`, `TlsConfig`, `IPWhitelistValidator`
  and the configuration structs are removed. The API is now `Server`, `Client`, `Identity`,
  `Trust`, `Policy` and `PeerInfo`.
- A single IP allow-list, `Policy::allowed_networks`, with fail-closed semantics: `None` is no
  filtering, `Some(empty)` denies all, IPv4-mapped IPv6 is matched as IPv4.
- TLS 1.3 only. There is no TLS 1.2 option.
- Minimum supported Rust version is 1.89.
- License is the SPDX identifier `GPL-3.0-only`.
- Adapter APIs are new: mtls-actix `on_connect`, `MtlsGuard`, `ClientCert`, `rustls_config`;
  mtls-rocket `MtlsPeer`; mtls-grpc `incoming`, `connect`, `MtlsInterceptor`, `ALPN_H2`.

### Added

- aws-lc-rs crypto provider with X25519MLKEM768 key exchange preferred (not on mtls-rocket).
- No session tickets, session cache, resumption or 0-RTT on the server and client built by
  mtls-core.
- Optional CRLs. With CRLs, every issuer in a peer chain needs one (unknown status is denied)
  and expired CRLs are refused. Two CRLs from the same issuer are rejected at load time with
  `Error::Pem`; CRLs partitioned by issuing distribution point are not supported: merge them
  into one CRL per issuer.
- Optional SPKI SHA-256 pins on both sides (`Policy::spki_pins`, `parse_pin`).
- Handshake timeout (10 s) on `Server::accept`, the accept loop and `Client::connect`; a cap of
  256 concurrent handshakes on the server accept loop (mtls-actix and mtls-rocket use the
  framework's limits).
- IP allow-list checked on the socket address before any TLS byte (server) and on every
  resolved address before dialing (client).
- A working mtls-grpc adapter for tonic 0.14.
- `test-util` feature with `TestPki`, which generates certificates at run time.
- Supply-chain gates in CI: fmt, clippy, tests, ring and old-rustls gates, cargo-deny,
  cargo-audit, MSRV check and a publish dry run. `#![forbid(unsafe_code)]` workspace-wide.
- Hand-written `Debug` for `Identity`, `Server`, `Client` and `PeerInfo` that prints no key or
  certificate bytes.

### Removed

- YAML/TOML-style configuration structs and the TLS version and cipher settings.
- The `X-Client-Cert`, `X-Forwarded-For`, `Forwarded` and `X-Real-IP` header handling.
- `IMPLEMENTATION_GUIDE.md` and the committed test key files.
- The `rustls-pemfile` dependency and rustls 0.22.
