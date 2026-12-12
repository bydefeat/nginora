# Changelog

All notable changes to **Nginora** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
as defined in [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md#9-versioning-support-window--deprecation-policy).

---

## [Unreleased]

### Added
- Complete production architecture and specification blueprint (`v1.0-spec`) targeting **Cloudflare Pingora (`>= 0.9.1`)** and Rust `1.85+` (Edition 2024):
  - Master specification ([SPECS.md](SPECS.md)) covering `FR-001`–`FR-095`, `NFR-001`–`NFR-018`, quantitative SLOs, and 10 explicit Nginx OSS pain-point resolutions (`G1`–`G10`).
  - AI Agent & Contributor Operating Manual ([AGENTS.md](AGENTS.md)) and Contribution Guidelines ([CONTRIBUTING.md](CONTRIBUTING.md)).
  - Control Plane / Data Plane architecture ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)): 11-crate acyclic Cargo workspace, Pingora `ProxyHttp` lifecycle, `LocalResponseWriter`, compact IR rollback ring buffer, and hot-path allocation/cache-line budget.
  - Formal `.conf` EBNF grammar, 16-case static + variable `proxy_pass` truth table, stock Ubuntu/Debian/Alpine distro compatibility matrix, `auth_request`, `mirror`, `split_clients`, `nginora-fastcgi`, and `NGN-E/W/I` diagnostic code registry ([docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md)).
  - Hybrid $O(k)$ Nginx-exact / `matchit` router, load balancing, active health checks, dynamic TTL-aware DNS, HTTP/2 (`421 Misdirected Request`), WebSocket (`CVE-2026-2833` strict `101` gating), gRPC, SSE, static files, and `pingora-cache` / `TinyUFO` ([docs/ROUTING_AND_PROXY_ENGINE.md](docs/ROUTING_AND_PROXY_ENGINE.md)).
  - Dual-Tier Zero-Downtime Reload (`ArcSwap` + Pingora `upgrade_sock` FD handoff), synchronous UDS `nginora -s reload`, custom `ShutdownSignalWatch` bridging, and POSIX fork-safety ([docs/HOT_RELOAD_AND_LIFECYCLE.md](docs/HOT_RELOAD_AND_LIFECYCLE.md)).
  - Native in-process WAF (fixed-capacity set-associative exact GCRA + `pingora-limits` CMS + Redis Lua GCRA, OWASP CRS, Pingora early body buffering with anti-evasion guards, stateless HMAC JS/PoW challenge), `instant-acme` automated TLS, and Dynamic Control Plane Admin API ([docs/WAF_ACME_AND_ADMIN_API.md](docs/WAF_ACME_AND_ADMIN_API.md), [docs/api/openapi-admin-v1.yaml](docs/api/openapi-admin-v1.yaml)).
  - 6-layer testing strategy including 14-category Nginx Conformance Suite, `nginx:stable` Differential Oracle, Pebble ACME E2E, reload chaos, fuzzing, and `B1`–`B7` benchmarks ([docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md)).
  - Security threat model ([SECURITY.md](SECURITY.md), [docs/SECURITY.md](docs/SECURITY.md)), Linux operations & SRE runbooks ([docs/OPERATIONS_AND_DEPLOYMENT.md](docs/OPERATIONS_AND_DEPLOYMENT.md)), build/packaging/release lifecycle ([docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md)), 5-phase delivery roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)), 5 ADRs (`docs/adr/`), and reference configs/fixtures (`examples/`).
- Adopted [Apache License 2.0](LICENSE) matching Cloudflare Pingora.
