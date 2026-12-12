//! Core mTLS primitives (TLS 1.3, aws-lc-rs) with IP allow-listing and certificate pinning.

pub mod error;
#[cfg(feature = "test-util")]
pub mod test_util;

pub use error::{Error, Result};
