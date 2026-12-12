#![doc = include_str!("../README.md")]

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
