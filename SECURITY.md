# Security

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| 0.1.x | no; to be yanked. It had security defects, see CHANGELOG.md |

## Threat model

mTLS plus the IP allow-list defend against:

- Peers without a certificate from a CA you trust (client certificates are required).
- Peers connecting from networks outside `Policy::allowed_networks`, rejected before any TLS
  byte on the server.
- Peers whose certificate key is not on your pin list, when you configure pins.
- Revoked certificates, only when you supply CRLs for every issuer in the chain.
- Slow or numerous half-open handshakes (timeout and concurrency cap), on the paths where this
  library owns the accept loop.

They do not defend against:

- A compromised CA: it can issue certificates the library accepts.
- A stolen client private key. Revocation helps only if you publish CRLs, and mtls-rocket does
  not check them.
- IP spoofing on networks where source addresses can be forged. The allow-list is an extra
  layer, not authentication.
- Deployments behind a TLS-terminating proxy or load balancer. The library sees the proxy's
  address and certificate, not the client's, and never reads `X-Forwarded-For`, `Forwarded`,
  `X-Real-IP` or `X-Client-Cert`. mTLS must terminate in this process.
- A route that does not use the adapter's guard or middleware (mtls-rocket in particular).
- A leaked test CA: the 0.1.0 test CA key is public in git history; never trust that CA.

## Defaults

| Setting | Default | Why |
|---|---|---|
| TLS versions | 1.3 only | No downgrade path; no TLS 1.2 option exists |
| Key exchange | X25519MLKEM768 preferred | Hybrid post-quantum; rustls aws-lc-rs default order |
| Resumption, tickets, 0-RTT | off | A resumed session skips client certificate verification; 0-RTT is replayable |
| Client certificate | required | No anonymous mode |
| Server certificate | verified by webpki against your CA(s) | |
| CRLs | none | Revocation checking is opt-in |
| CRL with unknown status | denied | Every issuer in the chain needs a CRL |
| Expired CRL | refused | A stale CRL can hide new revocations |
| Two CRLs, same issuer | rejected at load | webpki would consult only the first |
| IP allow-list | `None` = no filtering | `Some(empty)` denies all; IPv4-mapped IPv6 matched as IPv4 |
| Handshake timeout | 10 s | Bounds slow clients |
| Concurrent handshakes | 256 (0 panics) | Bounds resource use; accept loop only. The loop may also buffer up to 256 verified streams, so up to 512 connections are held |
| SPKI pins | none | Optional; checked after chain validation, both sides |
| Private keys | in `Zeroizing`, only in `Identity` | Debug output prints no key bytes |

CRLs partitioned by issuing distribution point are not supported: merge them into one CRL per
issuer. Configs are built once, so rotate a CRL by building a new `Trust` and `Server`/`Client`;
when a loaded CRL passes its `nextUpdate`, every peer of that issuer is denied until then.

Unix key files readable by group or others log a warning but are not refused. In Kubernetes,
mount key secrets with `defaultMode: 0400`. `Identity::from_pem` does not wipe the buffer you
pass in; `Identity::from_pem_files` wipes its own.

## Differences by adapter

| | tcp, grpc | actix | rocket |
|---|---|---|---|
| Who owns the handshake | this library | actix | Rocket (rustls on `ring`) |
| IP allow-list | before any TLS byte | after the handshake, per request (403) | after the handshake, per request (403) |
| Handshake timeout and cap | `Policy` values | actix: 3 s and `max_connection_rate` (256) | Rocket's |
| ALPN | `Policy::alpn` (gRPC needs `ALPN_H2`) | owned by actix; `Policy::alpn` ignored | Rocket's |
| CRLs | yes | yes | no |
| Resumption and tickets | off | off | on (resumed sessions reuse the earlier verified certificate) |
| Post-quantum key exchange | yes | yes | no (X25519, P-256, P-384) |
| TLS versions | 1.3 | 1.3 | 1.2 and 1.3 by Rocket's defaults; 1.3 only if `tls.ciphers` is `CipherSuite::TLS_V13_SET` |
| Unprotected paths | none | routes outside the `MtlsGuard` wrap (`ClientCert` alone applies no `Policy`) | routes without `MtlsPeer` |

Rocket also needs `tls.mutual.mandatory = true`, and fairings must not call `Request::set_remote`.

## Supply chain

`deny.toml` denies yanked crates, advisory ignores are empty, wildcards and unknown registries
or git sources are denied, and licenses must be on an allow list. CI runs fmt, clippy with
`-D warnings`, tests, cargo-deny, cargo-audit, an MSRV 1.89 check and a publish dry run. A CI
gate keeps `ring` out of mtls-core, mtls-tcp, mtls-actix and mtls-grpc (it enters only through
Rocket), and another rejects rustls 0.21 and 0.22. `unsafe_code` is forbidden workspace-wide.
`aws-lc-rs` is built with its `prebuilt-nasm` feature (prebuilt assembler objects used on Windows
MSVC when nasm is absent), which is a binary build input.

## Reporting a vulnerability

Email devsecurity@ewasila.com with a description and, if possible, a reproduction. Please do
not open a public issue for an undisclosed vulnerability. Researchers who report responsibly are
acknowledged if they wish.
