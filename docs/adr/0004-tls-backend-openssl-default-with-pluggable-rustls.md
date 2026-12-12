# ADR-0004: `pingora-openssl` Default TLS Backend With Pluggable `TlsProvider` (`rustls` Opt-in)

- **Status**: Accepted
- **Date**: 2026-12-13

## Context

Nginora requires production-grade TLS termination with:
- Dynamic multi-domain SNI certificate selection across thousands of domains on shared port `443`.
- Zero-downtime hot swapping of certificates updated via `nginora -s reload`, `nginora-acme` (`instant-acme`), or `POST /v1/certs/upload`.
- Dynamic ALPN interception (`acme-tls/1`) for TLS-ALPN-01 ACME challenges.
- Mutual TLS (`ssl_verify_client`), OCSP stapling, and optional enterprise FIPS compliance.

In Cloudflare Pingora (`0.9.x`):
- **`pingora-openssl` / `pingora-boringssl`** are battle-tested at Cloudflare production scale and expose mature `TlsAccept` / native OpenSSL handshake callbacks (`set_servername_callback`, ALPN selection) ideal for lock-free dynamic SNI lookups.
- **`pingora-rustls`** offers compelling pure-Rust memory safety, but upstream Pingora's `pingora-rustls` support has historically remained experimental with narrower hooks for runtime-swapped in-memory `ServerConfig` / `ResolvesServerCert` integration.

## Decision

1. Default production builds of Nginora compile against **`pingora-openssl`** (with a Cargo feature flag `tls-boringssl` for BoringSSL/FIPS builds).
2. All Nginora code interacts with TLS strictly through an internal **`TlsProvider` abstraction** and a backend-agnostic `Arc<ArcSwap<CertStore>>` holding exact, wildcard, ALPN-01, and default certificate bundles.
3. Provide an opt-in Cargo feature **`--features tls-rustls`** implementing `TlsProvider` via `rustls::server::ResolvesServerCert` backed by the identical `CertStore`, enabling pure-Rust deployments and tracking upstream `pingora-rustls` stabilization.

## Consequences

### Positive
- Day-1 production stability for dynamic multi-domain SNI, ALPN `acme-tls/1`, mTLS, OCSP stapling, and FIPS compliance on Pingora `0.9+`.
- Clean internal boundary ensures future migration to `pingora-rustls` as default (once upstream Pingora graduates it from experimental) requires zero changes to `nginora-config`, `nginora-acme`, or `nginora-admin`.

### Negative / Trade-offs
- Default release builds dynamically or statically link OpenSSL/BoringSSL C libraries (mitigated by pinning patched OpenSSL 3.x / BoringSSL builds and tracking advisories in CI).
- Maintaining two TLS provider adapters requires running the `tls-sni-mtls.yaml` conformance suite against both `--features tls-openssl` and `--features tls-rustls` in CI.
