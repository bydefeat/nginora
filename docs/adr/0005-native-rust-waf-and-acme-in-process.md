# ADR-0005: Native In-Process Rust WAF & `instant-acme` Engine Over External Sidecars

- **Status**: Accepted
- **Date**: 2026-12-13

## Context

In typical Nginx OSS deployments, operators bolt on two fragile external components to achieve production readiness:
1. **WAF / Anti-DDoS**: ModSecurity v3 (C++ connector prone to segfaults, latency spikes, and complex builds) or OpenResty Lua scripts (creating an unmaintained fork ecosystem).
2. **Automated SSL**: Certbot cron jobs writing challenge files to shared webroots and running `nginx -s reload` hooks, causing expired certs when hooks silently fail and unnecessary reload storms.

Meanwhile, standalone reverse proxies without built-in WAF and ACME struggle to differentiate against Caddy (seamless ACME) or Pingap (minimal TOML proxy).

## Decision

Nginora embeds both **`nginora-waf`** and **`nginora-acme`** natively in-process as first-class, zero-`unsafe` Rust crates:
1. **Native In-Process WAF (`nginora-waf`)**:
   - Executes global Stage-1 checks in Pingora's `early_request_filter` (global IP/CIDR/GeoIP/ASN bans + volumetric `pingora-limits` CMS flood detection + global `limit_conn`) and Stage-2 checks in `request_filter` BEFORE `upstream_peer` (scoped `server`/`location` `allow`/`deny` & `limit_conn`, fixed-capacity sharded set-associative exact GCRA + optional Redis Lua GCRA for Nginx `limit_req`, OWASP CRS-compatible Aho-Corasick + linear-time `regex` engine using Pingora's native early body buffering with bounded decompression & anti-truncation controls, stateless HMAC JS/PoW anti-bot challenge with anti-replay cache).
   - Configured cleanly via inheritable `waf {}` blocks and mutated live via `nginora-admin`.
2. **Native In-Process ACME (`nginora-acme`)**:
   - Built on `instant-acme` (`>= 0.8`), intercepting HTTP-01 directly in `request_filter` Sub-phase 2a (`Ok(true)` BEFORE `server_name` routing, HTTP→HTTPS redirects, or Stage-2 WAF!) and TLS-ALPN-01 inside `TlsAccept`, plus pluggable DNS-01 providers for wildcards.
   - Hot-swaps renewed certificates into `ArcSwap<CertStore>` without restarting workers or triggering reloads.

## Consequences

### Positive
- Single-binary deployment delivers reverse proxy + API gateway + WAF + Anti-DDoS + Automated TLS with zero external daemons or C++ ABI hazards.
- Aho-Corasick pre-filtering keeps WAF P99 latency overhead `< 200 µs` while linear-time `regex` eliminates ReDoS attack vectors.
- ACME HTTP-01 and TLS-ALPN-01 work transparently even behind aggressive `return 301 https://...` redirects or WAF `block` rules.
- Both modules are modular Cargo features (`default = ["waf", "acme", "admin"]`) so ultra-minimal edge builds can compile them out cleanly if desired.

### Negative / Trade-offs
- Larger surface area to maintain and verify (addressed by dedicated E2E suites in [TESTING_STRATEGY.md](../TESTING_STRATEGY.md): OWASP false-positive corpus, fuzzing, and containerized Pebble ACME E2E tests).
- Multi-node HA clusters using ACME require configuring shared storage or Redis lease locking to avoid hitting Let's Encrypt issuance rate limits across replicas.
