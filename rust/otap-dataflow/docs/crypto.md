# Cryptography

Otel Arrow uses [Rustls](https://docs.rs/rustls/latest/rustls/) for its crypto
capabilities. Rustls leverages a single configurable process-wide crypto provider
backend.

It is used in TLS handshakes and OAuth2 assertion signing and verification.

There is a single crypto provider by process, but as Otel Arrow builds multiple
targets, there are multiple installers:

- `otap` has `crypto::{selected_crypto_provider, install_crypto_provider, ensure_crypto_provider}`.
- `ctl` has `crypto::ensure_crypto_provider`.
- `admin-api` has `http_backend::ensure_crypto_provider`.
- some tests hardcode `crypto::ring` in their helpers.

## Choose a provider during build

Available crypto providers are:

| Feature | Backend | Typical use |
| --- | --- | --- |
| `crypto-ring` | `ring` | Explicit Ring backend |
| `crypto-aws-lc` | `aws-lc-rs` | Alternative rustls backend |
| `crypto-openssl` | `rustls-openssl` | OpenSSL-based deployments on Linux. Recommended starting point for FIPS |
| `crypto-symcrypt` | `rustls-symcrypt` | SymCrypt-based deployments on Windows |

The default collector build requests `crypto-default`: SymCrypt on Windows
and AWS-LC on other targets.

```sh
cargo build <some package> <any option not related to features>  # Will build crypto-default.
```

To select another provider, disable the package's default features and enable
the desired provider:

```sh
cargo build <some package> \
--no-default-features \  # Required.
--features crypto-openssl,<other features to enable>  # Enable the desired crypto provider, and any package-specific feature.
```

Typically, you would compile with exactly and explicitly one crypto provider.
`admin-api` is an exception, see below.

## Verify the compiled dependencies

From the Rust workspace, run the [provider matrix](../scripts/check-crypto-providers.py).
Pass `crypto-default` to check only the target's default provider. The script
builds each package with `crypto-default` and verifies that its dependency
tree contains only the expected provider: SymCrypt on Windows or AWS-LC
elsewhere.

## Admin API

Typically, a single crypto provider should be compiled. But `admin-api`, which
implements an embedabble SDK to integrate with the Admin API, will pick among
multiple compiled backends with the following precedence
`crypto-openssl` > `crypto-aws-lc` > `crypto-ring`.

An already installed process-wide provider takes precedence. Do not rely on this
order for collector builds; select a single provider explicitly.

## Forward features

Crates can feature forward the feature for requested crypto provider:

```toml
# In Cargo.toml

[features]
crypto-ring = ["otel-arrow-dfe-otap/crypto-ring", "dep:rustls"]  # Example when depending on otap.
```

## FIPS-oriented deployments

Use `crypto-openssl` as a starting point when your environment requires an
OpenSSL-based cryptographic stack. Selecting this feature is not a FIPS compliance
or certification claim: you must validate the OpenSSL build, runtime configuration,
operating environment, and deployment.

## OAuth2 assertion signing

The JWT-bearer grant uses a provider-neutral `jsonwebtoken` adapter backed by the
selected rustls provider. It supports RSA PKCS#1 v1.5 algorithms RS256, RS384, and
RS512, but not JWKs.

Without a `crypto-*` feature, the extension rejects JWT-bearer configuration at
construction. The client-credentials grant does not need assertion signing, but
HTTPS token requests still require a TLS provider.
