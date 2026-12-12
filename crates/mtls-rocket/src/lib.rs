//! Rocket adapter: a fail-closed request guard over Rocket's own mutual TLS.
//!
//! Rocket 0.5 terminates TLS itself (rustls 0.23 on the `ring` provider as of 0.5.4) and
//! verifies the client chain against `tls.mutual.ca_certs`. This crate cannot reach that
//! handshake or its configuration; [`MtlsPeer`] adds the [`Policy`] IP allow-list and SPKI pins
//! after it, from the certificate Rocket verified and the socket address.
//!
//! ```no_run
//! use mtls_core::Policy;
//! use mtls_rocket::MtlsPeer;
//! use rocket::{get, routes, Build, Rocket};
//!
//! #[get("/")]
//! fn whoami(peer: MtlsPeer<'_>) -> String {
//!     peer.cert.subject().to_string()
//! }
//!
//! fn app(policy: Policy) -> Rocket<Build> {
//!     rocket::build().manage(policy).mount("/", routes![whoami])
//! }
//! ```
//!
//! # Limits on this path
//!
//! Rocket builds its own TLS server config, so unlike the other mtls-rs adapters:
//!
//! - **No revocation checking.** Rocket exposes no CRL configuration, so revoked client
//!   certificates are accepted; `Trust::with_crl_pem` and friends do not apply here.
//! - **Session resumption is on.** Rocket's listener keeps a 1024-entry session cache and issues
//!   session tickets; a resumed session reuses the client certificate verified at the original
//!   handshake without verifying it again.
//! - **No post-quantum key exchange.** The `ring` provider offers only X25519, P-256 and P-384,
//!   not the hybrid X25519MLKEM768 the aws-lc-rs adapters negotiate.
//! - **TLS 1.2 is on by default.** Set `tls.ciphers` to `CipherSuite::TLS_V13_SET` for TLS 1.3
//!   only.
//!
//! Also:
//!
//! - Set `tls.mutual.mandatory = true` in the Rocket config so clients without a certificate
//!   are refused at the handshake.
//! - IP decisions use the socket address ([`Request::remote`]) only. `X-Real-IP` and Rocket's
//!   `client_ip()` are never read; behind a reverse proxy the checked address is the proxy's.
//!   Do not call `Request::set_remote` in a fairing: the guard trusts `remote()`.
//! - Only routes that take [`MtlsPeer`] are protected. A route without the guard is
//!   unauthenticated, even when `tls.mutual.mandatory` is set: Rocket checks the chain, not the
//!   [`Policy`].
//! - The guard runs per request, so a peer from a denied IP completes the TLS handshake first.
//!   `Policy::handshake_timeout`, `Policy::max_pending_handshakes` and `Policy::alpn` do not
//!   apply; Rocket owns the listener.

use mtls_core::{PeerInfo, Policy};
use rocket::{
    http::Status,
    mtls::Certificate,
    request::{FromRequest, Outcome, Request},
};
use std::net::SocketAddr;

/// A request from a client whose certificate and socket IP pass the managed [`Policy`].
///
/// Register the policy with `rocket::build().manage(policy)`. Outcomes, in evaluation order:
///
/// | Condition                                      | Outcome                     |
/// |------------------------------------------------|-----------------------------|
/// | no `Policy` managed                            | `Error(500)`                |
/// | no socket address                              | `Error(403)`                |
/// | socket IP not allowed                          | `Error(403)`                |
/// | no certificate, or Rocket rejected it          | `Error(401)`                |
/// | certificate SPKI unparsable                    | `Error(401)`                |
/// | SPKI matches no pin                            | `Error(403)`                |
///
/// The guard never forwards, so a lower-ranked route on the same path is not reached.
#[derive(Debug)]
pub struct MtlsPeer<'r> {
    /// The end-entity certificate Rocket verified during the handshake.
    pub cert: Certificate<'r>,
    /// The socket address of the peer (never taken from a header).
    pub remote: SocketAddr,
    /// SHA-256 over the certificate's SubjectPublicKeyInfo DER.
    pub spki_sha256: [u8; 32],
}

/// Why [`MtlsPeer`] rejected a request. Carries no IP or certificate data, since Rocket logs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MtlsError {
    /// No [`Policy`] is managed by this Rocket instance.
    NoPolicy,
    /// The request has no socket address.
    NoRemote,
    /// The socket IP is not on the allow-list.
    IpDenied,
    /// No client certificate, or one that Rocket or the SPKI parser rejected.
    Certificate,
    /// The certificate's SPKI matches no configured pin.
    PinMismatch,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for MtlsPeer<'r> {
    type Error = MtlsError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, MtlsError> {
        let Some(policy) = req.rocket().state::<Policy>() else {
            return Outcome::Error((Status::InternalServerError, MtlsError::NoPolicy));
        };
        let Some(remote) = req.remote() else {
            return Outcome::Error((Status::Forbidden, MtlsError::NoRemote));
        };
        if policy.check_ip(remote.ip()).is_err() {
            return Outcome::Error((Status::Forbidden, MtlsError::IpDenied));
        }
        // Rocket forwards when no certificate is presented; turn that into a hard 401.
        let Outcome::Success(cert) = Certificate::from_request(req).await else {
            return Outcome::Error((Status::Unauthorized, MtlsError::Certificate));
        };
        let Ok(spki_sha256) = PeerInfo::spki_of(cert.as_bytes()) else {
            return Outcome::Error((Status::Unauthorized, MtlsError::Certificate));
        };
        if policy.check_pin(&spki_sha256).is_err() {
            return Outcome::Error((Status::Forbidden, MtlsError::PinMismatch));
        }
        Outcome::Success(MtlsPeer {
            cert,
            remote,
            spki_sha256,
        })
    }
}
