//! Connection policy: IP allow-list and SPKI pins. Fail-closed.

use crate::{Error, Result};
use ipnetwork::IpNetwork;
use std::{net::IpAddr, time::Duration};

/// Policy every adapter consults for IP and pin decisions.
///
/// `None` means "no filtering"; `Some(empty)` means "deny everything".
#[derive(Debug, Clone)]
pub struct Policy {
    /// Allowed peer networks.
    pub allowed_networks: Option<Vec<IpNetwork>>,
    /// Allowed SHA-256 hashes of the peer certificate SubjectPublicKeyInfo.
    pub spki_pins: Option<Vec<[u8; 32]>>,
    /// Maximum time for a TLS handshake.
    ///
    /// Enforced by `Server::accept`, `Server::spawn_accept_loop` and `Client::connect` only.
    /// Adapters whose framework owns the accept loop (actix, rocket) apply the framework's own limits.
    pub handshake_timeout: Duration,
    /// Maximum number of concurrent in-flight handshakes.
    ///
    /// Enforced by `Server::spawn_accept_loop` only (`Server::accept` and `Client::connect` apply no cap).
    /// Adapters whose framework owns the accept loop (actix, rocket) apply the framework's own limits.
    pub max_pending_handshakes: usize,
    /// ALPN protocols to offer/accept.
    pub alpn: Vec<Vec<u8>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allowed_networks: None,
            spki_pins: None,
            handshake_timeout: Duration::from_secs(10),
            max_pending_handshakes: 256,
            alpn: Vec::new(),
        }
    }
}

impl Policy {
    /// Check a socket IP; IPv4-mapped IPv6 is matched as IPv4.
    pub fn check_ip(&self, ip: IpAddr) -> Result<()> {
        let Some(nets) = &self.allowed_networks else {
            return Ok(());
        };
        let canon = ip.to_canonical();
        if nets.iter().any(|n| n.contains(canon)) {
            Ok(())
        } else {
            Err(Error::IpDenied(ip))
        }
    }

    /// Check a SHA-256 SPKI hash against the configured pins.
    pub fn check_pin(&self, spki_sha256: &[u8; 32]) -> Result<()> {
        match &self.spki_pins {
            Some(pins) if !pins.contains(spki_sha256) => Err(Error::PinMismatch),
            _ => Ok(()),
        }
    }
}

/// Parse a 32-byte pin from hex (either case, optional `:` separators).
pub fn parse_pin(hex: &str) -> Result<[u8; 32]> {
    let bad = || Error::InvalidPin(hex.to_owned());
    let digits: Vec<u8> = hex.bytes().filter(|&b| b != b':').collect();
    if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(digits.chunks(2)) {
        let s = std::str::from_utf8(pair).map_err(|_| bad())?;
        *o = u8::from_str_radix(s, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn nets(v: &[&str]) -> Policy {
        Policy {
            allowed_networks: Some(v.iter().map(|s| s.parse().unwrap()).collect()),
            ..Policy::default()
        }
    }

    #[test]
    fn none_allows_all() {
        let p = Policy::default();
        assert!(p.check_ip(ip("1.2.3.4")).is_ok());
        assert!(p.check_ip(ip("2001:db8::1")).is_ok());
    }

    #[test]
    fn some_empty_denies_all() {
        let p = nets(&[]);
        assert!(matches!(p.check_ip(ip("1.2.3.4")), Err(Error::IpDenied(_))));
        assert!(matches!(p.check_ip(ip("::1")), Err(Error::IpDenied(_))));
    }

    #[test]
    fn v4_only_list_denies_native_v6() {
        let p = nets(&["10.0.0.0/8"]);
        assert!(matches!(
            p.check_ip(ip("2001:db8::1")),
            Err(Error::IpDenied(_))
        ));
        assert!(p.check_ip(ip("10.1.2.3")).is_ok());
    }

    #[test]
    fn v4_only_list_allows_mapped_v4() {
        let p = nets(&["10.0.0.0/8"]);
        assert!(p.check_ip(ip("::ffff:10.1.2.3")).is_ok());
        assert!(matches!(
            p.check_ip(ip("::ffff:192.168.0.1")),
            Err(Error::IpDenied(_))
        ));
    }

    #[test]
    fn pin_none_allows() {
        assert!(Policy::default().check_pin(&[0; 32]).is_ok());
    }

    #[test]
    fn pin_mismatch_denied() {
        let p = Policy {
            spki_pins: Some(vec![[1; 32]]),
            ..Policy::default()
        };
        assert!(p.check_pin(&[1; 32]).is_ok());
        assert!(matches!(p.check_pin(&[2; 32]), Err(Error::PinMismatch)));
        let empty = Policy {
            spki_pins: Some(vec![]),
            ..Policy::default()
        };
        assert!(matches!(empty.check_pin(&[1; 32]), Err(Error::PinMismatch)));
    }

    #[test]
    fn parse_pin_roundtrip() {
        let plain = "ab".repeat(32);
        let colon = vec!["AB"; 32].join(":");
        assert_eq!(parse_pin(&plain).unwrap(), [0xab; 32]);
        assert_eq!(parse_pin(&colon).unwrap(), [0xab; 32]);
        assert!(matches!(parse_pin(&plain[..63]), Err(Error::InvalidPin(_))));
        assert!(matches!(
            parse_pin(&"zz".repeat(32)),
            Err(Error::InvalidPin(_))
        ));
        assert!(matches!(
            parse_pin(&"+1".repeat(32)),
            Err(Error::InvalidPin(_))
        ));
    }
}
