# otel-arrow-dfe-crypto-default-features-indirection

This crate is currently pre-1.0. Its public API may evolve between minor
releases.

## Overview

This crate lets OTAP Dataflow crates expose a single `crypto-default` feature
while selecting the crypto provider at build time: SymCrypt on Windows and
AWS-LC on all other targets.

Cargo supports target-specific dependencies but not target-specific feature
definitions. Consumers such as [OTAP](../otap/Cargo.toml) declare this crate
as an optional dependency and enable its `windows` or `non-windows` feature
for the corresponding target. Their `crypto-default` feature enables that
dependency.

This crate re-exports the selected backend. The application still installs
the process-wide Rustls provider. See the
[cryptography guide](../../docs/crypto.md) for build examples and explicit
provider selection.
