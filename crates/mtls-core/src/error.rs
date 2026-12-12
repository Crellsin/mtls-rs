//! Error type. Messages never contain certificate or key bytes.

use std::net::IpAddr;

/// Errors returned by mtls-core.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// PEM could not be parsed.
    #[error("PEM error: {0}")]
    Pem(String),
    /// TLS-level failure.
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    /// Certificate verifier could not be built.
    #[error("verifier error: {0}")]
    Verifier(String),
    /// Certificate is malformed or unacceptable.
    #[error("certificate error: {0}")]
    Certificate(String),
    /// Peer IP is not on the allow-list.
    #[error("peer IP {0} denied")]
    IpDenied(IpAddr),
    /// Peer certificate does not match any configured pin.
    #[error("peer certificate does not match any pin")]
    PinMismatch,
    /// A pin string is malformed.
    #[error("invalid pin: {0}")]
    InvalidPin(String),
    /// Peer presented no certificate.
    #[error("no peer certificate presented")]
    NoPeerCertificate,
    /// Operation timed out.
    #[error("operation timed out")]
    Timeout,
    /// DNS resolution failed.
    #[error("DNS error: {0}")]
    Dns(String),
    /// Server name is not valid for TLS.
    #[error("invalid server name: {0}")]
    InvalidServerName(String),
}

/// Result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
