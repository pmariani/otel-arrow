//! Target-specific crypto provider selection for the `crypto-default` feature.
//!
//! Cargo does not support target-specific feature definitions. A feature cannot
//! directly enable one set of dependencies on Windows and another set on
//! non-Windows platforms.
//!
//! This crate provides an indirection layer that allows workspace crates to
//! expose a single `crypto-default` feature while selecting the appropriate
//! cryptographic backend at build time:
//!
//! - Windows: SymCrypt (`rustls-symcrypt`).
//! - Non-Windows: AWS-LC (`aws-lc-rs`).
//!
//! Consumers declare this crate as an optional dependency in their
//! target-specific dependency sections, enabling either the `windows` or
//! `non-windows` feature. Their `crypto-default` feature then enables this
//! dependency without needing to know which backend the target requires.
//!
//! This keeps the default provider selection separate from explicit provider
//! features such as `crypto-openssl` and `crypto-aws-lc`, avoiding unintended
//! activation of the default backend when another provider is requested.
//!
//! This crate only enables dependency features and re-exports the relevant
//! crates. It does not install a process-wide Rustls crypto provider.
//! Provider initialization remains the responsibility of the consumer.

#[cfg(all(windows, feature = "windows"))]
pub use {rustls_symcrypt, symcrypt};

#[cfg(not(windows))]
pub use rustls;

#[cfg(all(not(windows), feature = "non-windows"))]
pub use aws_lc_rs;
